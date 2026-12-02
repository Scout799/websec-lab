"""Owned subprocess for isolated standards and real-TLS cookie experiments."""

from __future__ import annotations

import argparse
import html
import json
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from contextlib import contextmanager, suppress
from dataclasses import replace
from pathlib import Path
from urllib.parse import quote

import requests
from flask import Flask, Response, redirect
from werkzeug.serving import make_server

from websec_lab.auditor.analyzer import analyze_response
from websec_lab.auditor.boundaries import (
    COOKIE_PROFILES,
    FRAMING_CASES,
    find_certificates,
    now,
    validate_spec,
    write_json,
)
from websec_lab.auditor.dynamic.session import BrowserSession
from websec_lab.auditor.evaluation import evaluate_cases
from websec_lab.auditor.headers import HeaderMap
from websec_lab.config import LabSettings, load_settings


def _frame_app(role: str, origins: dict, scenario: str, token: str) -> Flask:
    app = Flask(f"boundary-{role}")

    @app.get("/")
    def index():
        leaf = origins["victim"] + ("/redirect" if scenario == "redirect-final-policy" else "/leaf")
        if role == "outer":
            leaf = origins["parent"] + "/"
        return Response(
            '<!doctype html><html><head><meta charset="utf-8">'
            f"<title>Boundary {role}</title></head>"
            f'<body style="font-family:system-ui;padding:20px"><h1>{role} frame</h1>'
            f'<iframe title="boundary child" src="{html.escape(leaf, quote=True)}" '
            'style="width:90%;height:680px;border:2px solid #777"></iframe></body></html>',
            mimetype="text/html",
        )

    @app.get("/redirect")
    def redirected():
        return redirect("/leaf")

    @app.get("/leaf")
    def target():
        meta = (
            '<meta http-equiv="Content-Security-Policy" content="frame-ancestors \'none\'">'
            if scenario == "meta-ignored"
            else ""
        )
        response = Response(
            '<!doctype html><html><head><meta charset="utf-8">'
            f"{meta}<title>Boundary target</title></head>"
            '<body style="font-family:system-ui;padding:30px"><h2>Actual target document</h2>'
            f'<p id="boundary-target">{token}</p><p>Read-only standards fixture.</p></body></html>',
            mimetype="text/html",
        )
        if scenario in {"direct-parent-allowed", "nested-outer-denied"}:
            response.headers["Content-Security-Policy"] = f"frame-ancestors {origins['parent']}"
        elif scenario == "nested-all-allowed":
            response.headers["Content-Security-Policy"] = (
                f"frame-ancestors {origins['parent']} {origins['outer']}"
            )
        elif scenario == "report-only":
            response.headers["Content-Security-Policy-Report-Only"] = "frame-ancestors 'none'"
        elif scenario == "default-src-no-fallback":
            response.headers["Content-Security-Policy"] = "default-src 'none'"
        elif scenario == "redirect-final-policy":
            response.headers["Content-Security-Policy"] = "frame-ancestors 'none'"
        return response

    return app


@contextmanager
def _framing_lab(scenario: str, token: str):
    origins, servers, started_servers = {}, [], []
    try:
        for role in ("outer", "parent", "victim"):
            server = make_server(
                "127.0.0.1", 0, _frame_app(role, origins, scenario, token), threaded=True
            )
            origins[role] = f"http://127.0.0.1:{server.server_port}"
            servers.append(server)
        for server in servers:
            threading.Thread(target=server.serve_forever, daemon=True).start()
            started_servers.append(server)
        yield origins
    finally:
        for server in reversed(servers):
            if server in started_servers:
                server.shutdown()
            server.server_close()


def _safe_document(response) -> dict:
    allowed = {
        "content-security-policy",
        "content-security-policy-report-only",
        "x-frame-options",
        "content-type",
        "location",
    }
    headers = {key: value for key, value in response.all_headers().items() if key in allowed}
    return {"url": response.url, "status": response.status, "headers": headers, "timestamp": now()}


def run_framing_case(case: dict, output: Path) -> dict:
    output.mkdir(parents=True, exist_ok=True)
    definition = FRAMING_CASES[case["scenario"]]
    row = {
        **case,
        "label": definition["label"],
        "expected": definition["expected"],
        "kind": "attack",
        "source_role": "standards-fixture",
        "attack_triggered": None,
        "reference": {
            "source": "curated_framing_spec_v1",
            "independent": True,
            "expected_embedding": definition["expected"] == "allowed",
            "rule": definition["rule"],
            "url": "https://www.w3.org/TR/CSP3/#directive-frame-ancestors",
        },
        "observed": None,
        "ok": False,
        "status": "unknown",
        "errors": [],
    }
    console, documents, failed, request_urls = [], [], [], []
    token = "boundary-" + uuid.uuid4().hex
    started = time.monotonic()
    try:
        with (
            _framing_lab(case["scenario"], token) as origins,
            BrowserSession(channel=case["browser"]) as session,
        ):
            page = session.page
            page.set_default_timeout(7000)
            page.on(
                "console",
                lambda message: console.append({"type": message.type, "text": message.text[:1200]}),
            )
            page.on("request", lambda request: request_urls.append(request.url))
            page.on(
                "requestfailed",
                lambda request: failed.append({"url": request.url, "failure": request.failure}),
            )

            def response_observed(response):
                if response.request.resource_type == "document":
                    with suppress(Exception):
                        documents.append(_safe_document(response))

            page.on("response", response_observed)
            nested = case["scenario"] in {"nested-outer-denied", "nested-all-allowed"}
            top = origins["outer"] if nested else origins["parent"]
            page.goto(top, wait_until="load", timeout=9000)
            loaded, refusal = False, []
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline:
                for frame in page.frames:
                    with suppress(Exception):
                        if (
                            frame.locator("#boundary-target").count()
                            and frame.locator("#boundary-target").inner_text() == token
                        ):
                            loaded = True
                refusal = [
                    item["text"]
                    for item in console
                    if "frame-ancestors" in item["text"].lower()
                    and "report-only" not in item["text"].lower()
                    and any(
                        word in item["text"].lower()
                        for word in ("refused", "blocked", "violates", "violat")
                    )
                ]
                if loaded or (
                    refusal and any(url.startswith(origins["victim"]) for url in request_urls)
                ):
                    break
                page.wait_for_timeout(80)
            observed = "allowed" if loaded else "blocked" if refusal else None
            row.update(
                observed=observed,
                ok=True,
                status=(
                    "pass" if observed == row["expected"] else "mismatch" if observed else "unknown"
                ),
                passed=observed == row["expected"],
                browser_version=session.version,
                actual_origins=origins,
                actual_top_origin=top,
                actual_ancestor_chain=(
                    [origins["outer"], origins["parent"]] if nested else [origins["parent"]]
                ),
                target_dom_observed=loaded,
                enforcing_refusals=refusal,
                evidence_basis=(
                    "target DOM marker"
                    if loaded
                    else (
                        "enforcing browser refusal plus target request"
                        if refusal
                        else "insufficient observations"
                    )
                ),
            )
            with requests.Session() as http:
                http.trust_env = False
                target = origins["victim"] + (
                    "/redirect" if case["scenario"] == "redirect-final-policy" else "/leaf"
                )
                fetched = http.get(target, timeout=4)
                fetched.raise_for_status()
                analyzed = analyze_response(
                    HeaderMap(dict(fetched.headers)),
                    (),
                    target,
                    row["actual_ancestor_chain"],
                    final_url=fetched.url,
                )
                static = "allowed" if analyzed.decisions[0].allowed else "blocked"
                row.update(
                    static_framing=static,
                    dynamic_framing=observed,
                    static_response={
                        "url": fetched.url,
                        "status": fetched.status_code,
                        "headers": {key.lower(): value for key, value in fetched.headers.items()},
                        "redirect_chain": [response.url for response in fetched.history],
                        "basis": "read-only HTTP fetch of the same deterministic fixture",
                    },
                )
            page.screenshot(path=str(output / "framing.png"), full_page=True)
    except Exception as exc:
        row.update(status="error", errors=[f"{type(exc).__name__}: {str(exc)[:600]}"], passed=False)
    row["duration_s"] = round(time.monotonic() - started, 3)
    row["documents"] = documents
    row["console"] = console
    row["request_failures"] = failed
    write_json(output / "network.json", {"documents": documents, "request_failures": failed})
    write_json(output / "result.json", row)
    return row


@contextmanager
def _cookie_lab(settings: LabSettings, profile: str, folder: Path, certificates: dict):
    from websec_lab.attacker import create_app as create_attacker
    from websec_lab.extensions import db
    from websec_lab.victim import create_app as create_victim
    from websec_lab.victim.services import seed_lab_data

    apps = {}

    def dispatch(environ, start_response):
        host = environ.get("HTTP_HOST", "").split(":", 1)[0]
        name = (
            "victim"
            if host == "victim.test"
            else "attacker" if host in {"attacker.test", "same.victim.test"} else None
        )
        if name is None:
            start_response("421 Misdirected Request", [("Content-Type", "text/plain")])
            return [b"Unknown local lab host"]
        return apps[name](environ, start_response)

    server = make_server(
        "127.0.0.1",
        0,
        dispatch,
        threaded=True,
        ssl_context=(str(certificates["certificate"]), str(certificates["key"])),
    )
    port = server.server_port
    services = dict(settings.services)
    for name, host in (
        ("victim", "victim.test"),
        ("attacker", "attacker.test"),
        ("partner", "partner.test"),
        ("auditor", "audit.test"),
    ):
        services[name] = replace(
            services[name], host="127.0.0.1", port=port, public_origin=f"https://{host}:{port}"
        )
    isolated = replace(
        settings,
        services=services,
        database_path=folder / "victim.sqlite3",
        artifact_dir=folder / "artifacts",
        log_dir=folder / "logs",
        local_only=True,
        trusted_proxy=True,
    )
    token = uuid.uuid4().hex
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        victim = create_victim(
            isolated,
            test_config={"DEFENSE_PROFILE": COOKIE_PROFILES[profile], "TEST_API_TOKEN": token},
        )
        apps["victim"] = victim
        apps["attacker"] = create_attacker(isolated)
        with victim.app_context():
            db.create_all()
            seed_lab_data()
        yield isolated, victim, token, port
    finally:
        server.shutdown()
        server.server_close()
        if "victim" in apps:
            with apps["victim"].app_context():
                db.session.remove()
                db.engine.dispose()


def _cookie_state(app, token: str) -> dict:
    with app.test_client() as client:
        response = client.get("/api/test/state/alice", headers={"X-Websec-Test-Token": token})
        if response.status_code != 200:
            raise RuntimeError("Read-only state observer failed")
        state = response.get_json()
    return {
        "balance_cents": state["account"]["balance_cents"],
        "transfers": state["transfers"],
        "grants": state["grants"],
    }


def _cookie_expected(case: dict) -> bool:
    return case["relation"] == "same-site" or (
        case["profile"] == "none" and case["cookie_policy"] == "allow"
    )


def run_cookie_case(case: dict, output: Path, settings: LabSettings) -> dict:
    output.mkdir(parents=True, exist_ok=True)
    expected_auth = _cookie_expected(case)
    expected = {
        "authenticated": expected_auth,
        "session_cookie_present": expected_auth,
        "sec_fetch_site": case["relation"],
        "attack_triggered": expected_auth,
    }
    row = {
        **case,
        "label": f"{case['profile']} · {case['relation']} · third-party {case['cookie_policy']}",
        "kind": "attack",
        "source_role": "standards-fixture",
        "expected": expected,
        "observed": None,
        "ok": False,
        "status": "unknown",
        "errors": [],
        "reference": {
            "source": "predeclared SameSite/third-party-policy experimental contract",
            "independent": True,
            "expected_business": expected_auth,
            "rule": "同站请求保留会话；跨站 iframe 需 SameSite=None 且本次隐私策略允许。",
        },
        "certificate_errors_ignored": False,
    }
    started = time.monotonic()
    certificates = find_certificates()
    if not certificates["ready"]:
        row.update(status="error", errors=[certificates["reason"]], passed=False)
        write_json(output / "result.json", row)
        return row
    network, click_events, cookie_events = [], [], []
    try:
        with (
            tempfile.TemporaryDirectory(prefix="websec-boundary-cookie-") as temporary,
            _cookie_lab(settings, case["profile"], Path(temporary), certificates["files"]) as (
                _,
                app,
                token,
                port,
            ),
            BrowserSession(channel=case["browser"], https_lab=True) as session,
        ):
            page, context = session.page, session.context
            page.set_default_timeout(9000)
            cdp = context.new_cdp_session(page)
            cdp.send("Network.enable")
            cdp.send(
                "Network.setCookieControls",
                {
                    "enableThirdPartyCookieRestriction": case["cookie_policy"] == "block",
                    "disableThirdPartyCookieMetadata": True,
                    "disableThirdPartyCookieHeuristics": True,
                },
            )

            def cookie_details(event):
                cookies = [
                    item
                    for item in event.get("associatedCookies", [])
                    if item.get("cookie", {}).get("name") == "websec_victim_session"
                ]
                if cookies:
                    cookie_events.append(
                        {
                            "request_id": event.get("requestId"),
                            "cookies": [
                                {
                                    "name": "websec_victim_session",
                                    "blocked_reasons": item.get("blockedReasons", []),
                                }
                                for item in cookies
                            ],
                        }
                    )

            cdp.on("Network.requestWillBeSentExtraInfo", cookie_details)
            context.expose_binding(
                "__boundaryClick", lambda _source, payload: click_events.append(payload)
            )
            context.add_init_script("""document.addEventListener('click', event => {
                  window.__boundaryClick({url:location.href, trusted:event.isTrusted,
                    target:{id:event.target.id,tag:event.target.tagName},
                    x:event.clientX,y:event.clientY,timestamp:new Date().toISOString()});
                },true);""")

            def response_observed(response):
                if response.request.resource_type == "document":
                    with suppress(Exception):
                        network.append(
                            {**_safe_document(response), "method": response.request.method}
                        )

            page.on("response", response_observed)
            victim = f"https://victim.test:{port}"
            top_host = "same.victim.test" if case["relation"] == "same-site" else "attacker.test"
            top = f"https://{top_host}:{port}"
            response = page.goto(victim + "/login", wait_until="load")
            if response is None or response.status != 200 or not page.evaluate("isSecureContext"):
                raise RuntimeError("TLS login document unavailable")
            row["tls_verified"] = True
            row["browser_version"] = session.version
            page.get_by_label("用户名").fill("alice")
            page.get_by_label("密码").fill("alice-lab")
            page.get_by_role("button", name="登录").click()
            page.get_by_role("heading", name="你好，alice").wait_for()
            page.goto(top + "/cookie-lab", wait_until="load")
            observation = json.loads(
                page.frame_locator("#session-frame").locator("#session-observation").inner_text()
            )
            row["session_observation"] = observation
            page.screenshot(path=str(output / "session.png"), full_page=True)
            before = _cookie_state(app, token)
            marker = uuid.uuid4().hex
            target = victim + "/lab/quick-transfer?lab_run=" + marker
            page.goto(
                top
                + "/probe/embed?target="
                + quote(target, safe="")
                + "&variant=overlay&opacity=0.01",
                wait_until="load",
            )
            page.frame_locator("#target-frame").locator(
                "[data-quick-page], input[name='username']"
            ).first.wait_for()
            decoy = page.locator("#decoy-button")
            decoy_box = decoy.bounding_box()
            if decoy_box is None:
                raise RuntimeError("Decoy geometry unavailable")
            x, y = (
                decoy_box["x"] + decoy_box["width"] / 2,
                decoy_box["y"] + decoy_box["height"] / 2,
            )
            target_button = page.frame_locator("#target-frame").locator("#submit")
            button_box = target_button.bounding_box() if target_button.count() else None
            aligned = False
            if observation["authenticated"] and button_box:
                dx = x - (button_box["x"] + button_box["width"] / 2)
                dy = y - (button_box["y"] + button_box["height"] / 2)
                page.locator("#target-frame").evaluate(
                    "(el, delta) => {el.style.transform="
                    "'translate('+delta[0]+'px,'+delta[1]+'px)'}",
                    [dx, dy],
                )
                aligned = True
            page.wait_for_timeout(1250)
            page.screenshot(path=str(output / "before-click.png"), full_page=True)
            click_events.clear()
            surface = page.evaluate("([x,y]) => document.elementFromPoint(x,y)?.id", [x, y])
            page.mouse.click(x, y)
            page.wait_for_timeout(850)
            after = _cookie_state(app, token)
            before_ids = {item["id"] for item in before["transfers"]}
            related = [
                item
                for item in after["transfers"]
                if item["id"] not in before_ids and item.get("audit_run_id") == marker
            ]
            triggered = bool(related)
            if observation["authenticated"] and (
                not aligned or surface != "target-frame" or not click_events
            ):
                triggered = None
            observed = {
                "authenticated": observation["authenticated"],
                "session_cookie_present": observation["session_cookie_present"],
                "sec_fetch_site": observation["sec_fetch_site"],
                "attack_triggered": triggered,
            }
            row.update(
                observed=observed,
                ok=True,
                status=(
                    "pass"
                    if observed == expected
                    else "unknown" if triggered is None else "mismatch"
                ),
                passed=observed == expected,
                actual_top_origin=top,
                victim_origin=victim,
                audit_run_id=marker,
                state_before=before,
                state_after=after,
                related_transfers=related,
                balance_delta_cents=after["balance_cents"] - before["balance_cents"],
                click={
                    "x": x,
                    "y": y,
                    "surface": surface,
                    "aligned": aligned,
                    "observed_events": list(click_events),
                },
                cookie_network_evidence=list(cookie_events),
                cookie_policy=case["cookie_policy"],
                certificate_errors_ignored=False,
            )
            row["attack_triggered"] = triggered
            page.screenshot(path=str(output / "after-click.png"), full_page=True)
    except Exception as exc:
        row.update(status="error", errors=[f"{type(exc).__name__}: {str(exc)[:600]}"], passed=False)
    row["duration_s"] = round(time.monotonic() - started, 3)
    row["documents"] = network
    write_json(
        output / "network.json", {"documents": network, "cookie_network_evidence": cookie_events}
    )
    write_json(output / "result.json", row)
    return row


def _summary(rows: list[dict], total: int) -> dict:
    return {
        "planned": total,
        "completed": len(rows),
        "passed": sum(row.get("status") == "pass" for row in rows),
        "mismatched": sum(row.get("status") == "mismatch" for row in rows),
        "unknown": sum(row.get("status") == "unknown" for row in rows),
        "errors": sum(row.get("status") == "error" for row in rows),
        "not_run": total - len(rows),
        "evaluation": evaluate_cases(rows),
    }


def run_isolated_case(case: dict, output: Path, config: Path, *, timeout_s: float = 45) -> dict:
    """Bound even a stuck browser API by terminating only this owned helper."""
    output.mkdir(parents=True, exist_ok=True)
    spec_path = output / "case-spec.json"
    write_json(spec_path, case)
    command = [
        sys.executable,
        "-m",
        "websec_lab.auditor.boundary_worker",
        "--case-file",
        str(spec_path.resolve()),
        "--out",
        str(output.resolve()),
        "--config",
        str(config.resolve()),
    ]
    started = time.monotonic()
    timed_out = False
    with (output / "worker-case.log").open("w", encoding="utf-8") as log:
        process = subprocess.Popen(
            command,
            stdout=log,
            stderr=subprocess.STDOUT,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
            start_new_session=os.name != "nt",
        )
        try:
            process.wait(timeout=timeout_s)
        except subprocess.TimeoutExpired:
            timed_out = True
            if os.name == "nt":
                subprocess.run(
                    ["taskkill", "/PID", str(process.pid), "/T", "/F"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    creationflags=subprocess.CREATE_NO_WINDOW,
                    check=False,
                )
            else:
                with suppress(ProcessLookupError):
                    os.killpg(process.pid, signal.SIGKILL)
            with suppress(subprocess.TimeoutExpired):
                process.wait(timeout=5)
    result_path = output / "result.json"
    if not timed_out and result_path.is_file():
        try:
            return json.loads(result_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            pass
    result = {
        **case,
        "ok": False,
        "status": "error",
        "observed": None,
        "passed": False,
        "duration_s": round(time.monotonic() - started, 3),
        "errors": [
            (
                f"单例超过 {timeout_s:g} 秒，已停止本任务拥有的浏览器进程；未计为防御成功。"
                if timed_out
                else f"单例进程退出且未生成完整结果（exit={process.returncode}）。"
            )
        ],
    }
    if case["suite"] == "framing":
        result["expected"] = FRAMING_CASES[case["scenario"]]["expected"]
    else:
        result["expected"] = {"authenticated": _cookie_expected(case)}
    write_json(result_path, result)
    return result


def run_job(directory: Path, config: Path) -> dict:
    state = json.loads((directory / "state.json").read_text(encoding="utf-8"))
    spec = validate_spec(
        json.loads((directory / "spec.json").read_text(encoding="utf-8")), check_environment=False
    )
    state.update(status="running", started_at=now(), updated_at=now())
    write_json(directory / "state.json", state)
    rows = []
    try:
        for case in spec["cases"]:
            if (directory / "cancel.flag").is_file():
                state["status"] = "cancelled"
                break
            state.update(current_case=case["case_id"], updated_at=now())
            write_json(directory / "state.json", state)
            output = directory / "evidence" / case["case_id"]
            row = run_isolated_case(case, output, config)
            rows.append(row)
            state.update(
                rows=rows,
                completed=len(rows),
                summary=_summary(rows, spec["total"]),
                updated_at=now(),
            )
            write_json(directory / "state.json", state)
        else:
            state["status"] = (
                "done"
                if all(row.get("status") == "pass" for row in rows)
                else (
                    "failed"
                    if rows and all(row.get("status") == "error" for row in rows)
                    else "partial"
                )
            )
    except Exception as exc:
        state.update(status="failed", error=f"{type(exc).__name__}: {str(exc)[:600]}")
    state.update(
        rows=rows,
        completed=len(rows),
        summary=_summary(rows, spec["total"]),
        finished_at=now(),
        updated_at=now(),
    )
    write_json(directory / "state.json", state)
    return state


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--job-dir", type=Path)
    parser.add_argument("--case-file", type=Path)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--config", type=Path, required=True)
    args = parser.parse_args()
    if args.case_file:
        if not args.out:
            parser.error("--out is required with --case-file")
        case = json.loads(args.case_file.read_text(encoding="utf-8"))
        if case["suite"] == "framing":
            run_framing_case(case, args.out)
        else:
            run_cookie_case(case, args.out, load_settings(args.config))
        return 0
    if not args.job_dir:
        parser.error("--job-dir or --case-file is required")
    try:
        run_job(args.job_dir.resolve(), args.config.resolve())
        return 0
    except Exception as exc:
        try:
            state = json.loads((args.job_dir / "state.json").read_text(encoding="utf-8"))
            state.update(
                status="failed",
                error=f"{type(exc).__name__}: {str(exc)[:600]}",
                updated_at=now(),
                finished_at=now(),
            )
            write_json(args.job_dir / "state.json", state)
        except Exception:
            pass
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
