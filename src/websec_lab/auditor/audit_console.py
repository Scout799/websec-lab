"""Browser-facing audit console (M6/M7), so the audit can be run without a CLI.

The auditor service used to be API-only: operators had to know the CLI and then
find the generated HTML on disk. This page runs the same combined audit and
serves the resulting report, keeping every artifact where the CLI would put it.

Round-1 changes: every route reads one settings snapshot stored by the factory
(``LAB_SETTINGS``), the selected embedding origin is passed to the dynamic
probe as ``probe_origin``, and inputs are validated before any state-changing
step (defense swap, browser launch) runs.
"""

from __future__ import annotations

import json
import re
import uuid
from contextlib import suppress
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from flask import (
    Blueprint,
    abort,
    current_app,
    redirect,
    render_template,
    request,
    send_file,
    url_for,
)

from websec_lab.auditor.dynamic.runner import (
    LoginConfig,
    StateCheckConfig,
    shared_target_lock,
)
from websec_lab.auditor.fetch import is_local_target
from websec_lab.auditor.origins import parse_origin
from websec_lab.auditor.report import (
    run_combined_audit,
    write_html_report,
    write_json_report,
    write_markdown_report,
)
from websec_lab.auditor.scenarios import SCENARIOS
from websec_lab.config import LabSettings
from websec_lab.transport import is_lab_https, local_get, local_post

console_blueprint = Blueprint("audit_console", __name__)

RUN_ID_PATTERN = re.compile(r"^[0-9a-f]{6,32}$")
MAX_RECENT = 30
DEFENSE_CHOICES = (
    "keep",
    "none",
    "xfo-deny",
    "xfo-sameorigin",
    "csp-none",
    "csp-self",
    "csp-partner-allowlist",
    "confirm-reconfirm",
    "business-hardened",
    "frame-busting",
    "frame-busting-hidden",
    "coop-same-origin",
)
KNOWN_USERS = ("alice", "bob", "merchant")
AVAILABLE_BROWSERS = ("chrome", "msedge", "firefox")
VIEWPORT_CHOICES = ("desktop", "mobile")


def _settings() -> LabSettings:
    """The single settings snapshot saved by the app factory."""

    settings = current_app.config.get("LAB_SETTINGS")
    if not isinstance(settings, LabSettings):
        from websec_lab.config import load_settings

        settings = load_settings()
        current_app.config["LAB_SETTINGS"] = settings
    return settings


def _test_token() -> str:
    """One reading path for the victim test-API token (round-1 §2)."""

    import os

    return str(
        current_app.config.get("TEST_API_TOKEN")
        or os.getenv("WEBSEC_TEST_API_TOKEN")
        or "local-lab-only"
    )


def _victim_origin() -> str:
    victim = _settings().service("victim")
    origin = victim.public_origin.rstrip("/")
    # The console's state/login calls run on the host itself; for the default
    # HTTP lab the loopback origin is the directly reachable one.
    if not is_lab_https(origin):
        origin = f"http://127.0.0.1:{victim.port}"
    return origin


def _default_target() -> str:
    return f"{_victim_origin()}/lab/quick-transfer"


def _default_ancestor() -> str:
    return _settings().service("attacker").public_origin.rstrip("/")


def _current_defense() -> str:
    try:
        response = local_get(
            f"{_victim_origin()}/api/test/defense",
            headers={"X-Websec-Test-Token": _test_token()},
            timeout=3,
        )
        return str(response.json().get("profile", "unknown"))
    except Exception:  # noqa: BLE001 - display only
        return "unknown"


def _apply_defense(name: str) -> str | None:
    """Hot-swap the victim's defense profile before running the audit."""

    try:
        response = local_post(
            f"{_victim_origin()}/api/test/defense",
            json={"profile": name},
            headers={"X-Websec-Test-Token": _test_token()},
            timeout=5,
        )
    except Exception as exc:  # noqa: BLE001
        return f"无法切换防御档位：{type(exc).__name__}"
    if response.status_code != 200:
        detail = ""
        with suppress(Exception):
            detail = str(response.json().get("detail", ""))[:120]
        return f"切换防御档位失败（HTTP {response.status_code}）{detail}".strip()
    return None


def _reports_root() -> Path:
    return _settings().artifact_dir / "reports"


def _recent_reports() -> list[dict[str, str]]:
    root = _reports_root()
    if not root.is_dir():
        return []
    entries = []
    for directory in sorted(root.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True):
        if (
            not directory.is_dir()
            or not RUN_ID_PATTERN.fullmatch(directory.name)
            or not (directory / "report.html").is_file()
        ):
            continue
        entries.append(
            {
                "run_id": directory.name,
                "target": _report_field(directory, "target_url"),
                "scenario": _report_field(directory, "scenario"),
                "when": _report_field(directory, "created_at"),
            }
        )
        if len(entries) >= MAX_RECENT:
            break
    return entries


def _report_field(directory: Path, key: str) -> str:
    try:
        import json

        payload = json.loads((directory / "report.json").read_text(encoding="utf-8"))
        if key == "scenario":
            scenario = (payload.get("run_conditions") or {}).get("scenario")
            return SCENARIOS.get(scenario, {}).get("label") or scenario or "未标记"
        return str(payload.get(key) or "")
    except Exception:  # noqa: BLE001 - listing must not fail the page
        return ""


def _validate_inputs(
    target: str,
    ancestor: str,
    username: str,
    defense: str,
    with_click: bool,
    browsers_raw: str = "",
    viewport: str = "desktop",
    scenario: str = "overlay",
) -> str | None:
    """Check run conditions BEFORE any state-changing step (round-1 §2)."""

    if not target:
        return "请填写要审计的目标 URL。"
    if not is_local_target(target):
        return "审计器只允许本地目标（loopback 或 *.test）。"
    if ancestor and not is_local_target(ancestor):
        return "嵌入来源必须是本地实验来源（loopback 或 *.test）。"
    try:
        for url in (target, ancestor):
            if url:
                parts = urlsplit(url)
                if parts.username is not None or parts.password is not None:
                    return "实验地址不能包含用户名或密码。"
                if parts.port is not None and not 1 <= parts.port <= 65535:
                    return "实验地址端口格式不正确。"
        if ancestor:
            parts = urlsplit(ancestor)
            if parts.path not in ("", "/") or parts.query or parts.fragment:
                return "嵌入来源只填写协议、主机和端口。"
    except ValueError:
        return "实验地址或端口格式不正确。"
    if username and username.lower() not in KNOWN_USERS:
        return f"登录账号必须是本地测试账户之一：{'、'.join(KNOWN_USERS)}。"
    if defense not in DEFENSE_CHOICES:
        return f"未知防御档位：{defense}"
    if with_click and not username and scenario not in {"probe", "cursor"}:
        return "包含坐标点击测试时需要填写登录账号。"
    if browsers_raw:
        for name in browsers_raw.split(","):
            if name.strip() not in AVAILABLE_BROWSERS:
                return f"不支持的浏览器：{name.strip()}（可选：chrome、msedge、firefox）"
    if viewport not in VIEWPORT_CHOICES:
        return f"未知视口类型：{viewport}"
    if scenario not in SCENARIOS:
        return "请选择已支持的审计场景。"
    if scenario == "multistep" and urlsplit(target).path != "/lab/quick-transfer":
        return "多步骤验证的目标应为 /lab/quick-transfer，程序会先验证授权再验证转账。"
    if scenario in {"cursor", "window"}:
        if viewport != "desktop":
            return "光标劫持和双窗口连续点击使用桌面视口；触摸场景请单独选择。"
        if parse_origin(ancestor or _default_ancestor()) != parse_origin(_default_ancestor()):
            return "光标劫持和双窗口实验需使用本项目的攻击场景服务来源。"
        if not with_click:
            return "光标劫持和双窗口实验需要启用操作验证。"
    if scenario == "window" and urlsplit(target).path != "/lab/quick-transfer":
        return "双窗口实验的目标应为 /lab/quick-transfer。"
    return None


def _render_form(  # type: ignore[no-untyped-def]
    error: str | None = None,
    last_run: str = "",
    target: str | None = None,
    ancestor: str | None = None,
    active_task_id: str = "",
):
    return render_template(
        "auditor/audit.html",
        default_target=target or _default_target(),
        default_ancestor=ancestor or _default_ancestor(),
        default_login_origin=_victim_origin(),
        victim_port=_settings().service("victim").port,
        recent=_recent_reports(),
        last_run=last_run if RUN_ID_PATTERN.fullmatch(last_run) else "",
        active_task_id=active_task_id if RUN_ID_PATTERN.fullmatch(active_task_id) else "",
        defense_choices=DEFENSE_CHOICES,
        current_defense=_current_defense(),
        available_browsers=_available_browsers(),
        scenario_choices=SCENARIOS,
        error=error,
    )


def _available_browsers() -> list[dict[str, str]]:
    """Browsers actually installed on this machine (round-3 §1)."""

    from websec_lab.browser import discover_browsers

    found: dict[str, dict[str, str]] = {}
    for item in discover_browsers():
        if item.channel in AVAILABLE_BROWSERS and item.channel not in found:
            found[item.channel] = {"channel": item.channel, "name": item.name}
    return list(found.values())


@console_blueprint.get("/audit")
def audit_form():  # type: ignore[no-untyped-def]
    task_id = (request.args.get("task_id") or "").strip()
    task = None
    if RUN_ID_PATTERN.fullmatch(task_id):
        task = _task_queue().get_task(task_id)
    browser_choices = _available_browsers()
    return render_template(
        "auditor/audit.html",
        default_target=str(task["target"]) if task else _default_target(),
        default_ancestor=str(task["ancestor"]) if task else _default_ancestor(),
        default_username=str(task["account"]) if task else "alice",
        selected_browsers=(
            task["browsers"] if task else [item["channel"] for item in browser_choices[:1]]
        ),
        selected_viewport=str(task["viewport"]) if task else "desktop",
        selected_scenario=str(task.get("scenario", "overlay")) if task else "overlay",
        selected_trace=bool(task.get("trace")) if task else False,
        selected_click=bool(task.get("with_click")) if task else True,
        selected_signals=bool(task.get("collect_signals")) if task else False,
        scenario_choices=SCENARIOS,
        default_login_origin=_victim_origin(),
        victim_port=_settings().service("victim").port,
        recent=_recent_reports(),
        last_run="",
        active_task_id=task_id if RUN_ID_PATTERN.fullmatch(task_id) else "",
        defense_choices=DEFENSE_CHOICES,
        current_defense=_current_defense(),
        available_browsers=browser_choices,
        error=None,
    )


# ---- background task mode (round-2 §2) -------------------------------------


def _task_queue():  # type: ignore[no-untyped-def]
    from websec_lab.auditor.task_queue import get_queue

    return get_queue(_settings().artifact_dir / "auditor-tasks")


def _fingerprint(
    target: str,
    ancestor: str,
    username: str,
    defense: str,
    click: bool,
    *,
    browsers: tuple[str, ...] = ("chrome",),
    viewport: str = "desktop",
    enable_signals: bool = False,
    scenario: str = "overlay",
    trace: bool = False,
) -> str:
    import hashlib

    payload = {
        "target": target,
        "ancestor": ancestor,
        "account": username,
        "defense": defense,
        "click": click,
        "browsers": sorted(set(browsers)),
        "viewport": viewport,
        "signals": enable_signals,
        "scenario": scenario,
        "trace": trace,
    }
    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def _execute_audit(
    task_id: str,
    queue,
    password: str = "",
    browsers=None,
    viewport: str = "desktop",
    enable_signals: bool = False,
) -> None:
    """Keep each shared-target configuration stable for the complete run."""
    with shared_target_lock():
        _execute_audit_locked(task_id, queue, password, browsers, viewport, enable_signals)


def _execute_audit_locked(
    task_id: str,
    queue,
    password: str,
    browsers,
    viewport: str,
    enable_signals: bool,
) -> None:
    task = queue.get_task(task_id)
    if task is None:
        raise RuntimeError("task record vanished")
    target = str(task["target"])
    ancestor = str(task["ancestor"])
    username = str(task["account"])
    defense = str(task["defense"])
    with_click = bool(task["with_click"])
    scenario = str(task.get("scenario", "overlay"))
    trace = bool(task.get("trace", False))

    if defense != "keep":
        queue.set_phase(task_id, "defense")
        problem = _apply_defense(defense)
        if problem:
            raise RuntimeError(problem)

    login = None
    if username and password:
        login = LoginConfig(origin=_victim_origin(), username=username, password=password)
    state_check = None
    if with_click or enable_signals or parse_origin(target) == parse_origin(_victim_origin()):
        state_check = StateCheckConfig(
            victim_origin=_victim_origin(), username=username or "alice", token=_test_token()
        )

    results = []
    reports_root = _reports_root()
    reports_root.mkdir(parents=True, exist_ok=True)
    for browser_name in browsers or ("chrome",):
        result = {"browser": browser_name, "run_id": None, "status": "failed", "error": None}
        try:
            run_target = target
            if with_click or enable_signals:
                parts = urlsplit(target)
                query = [
                    (key, value)
                    for key, value in parse_qsl(parts.query, keep_blank_values=True)
                    if key != "lab_run"
                ]
                query.append(("lab_run", uuid.uuid4().hex))
                run_target = urlunsplit(parts._replace(query=urlencode(query)))
            report = run_combined_audit(
                target_url=run_target,
                ancestors=[ancestor or _default_ancestor()],
                click=with_click,
                login=login,
                state_check=state_check,
                browser_channel=browser_name,
                viewport_profile=viewport,
                probe_origin=ancestor or _default_ancestor(),
                evidence_root=_settings().artifact_dir / "auditor",
                collect_signals=enable_signals,
                scenario=scenario,
                trace=trace,
                progress=lambda phase: queue.set_phase(task_id, phase),
            )
            queue.set_phase(task_id, "report")
            final_dir = reports_root / report.run_id
            tmp_dir = reports_root / f".tmp-{report.run_id}"
            tmp_dir.mkdir()
            write_json_report(report, tmp_dir / "report.json")
            write_markdown_report(report, tmp_dir / "report.md")
            write_html_report(report, tmp_dir / "report.html")
            tmp_dir.rename(final_dir)
            result["run_id"] = report.run_id
            errors = (report.dynamic or {}).get("errors") or []
            if errors:
                result["error"] = "; ".join(str(error) for error in errors)[:500]
            elif enable_signals and report.signals.get("collection_status") == "failed":
                result["status"] = "partial"
                result["error"] = (
                    "信号采集失败：" + str(report.signals.get("error") or "原因未知")[:400]
                )
            else:
                result["status"] = "done"
        except Exception as exc:  # noqa: BLE001 - retain the other browser results
            result["error"] = f"{type(exc).__name__}: {exc}"[:500]
        results.append(result)
        queue.set_reports(task_id, results)

    succeeded = sum(item["status"] == "done" for item in results)
    usable = any(item["status"] in {"done", "partial"} for item in results)
    errors = [f"{item['browser']}: {item['error']}" for item in results if item["error"]]
    status = "done" if succeeded == len(results) else "partial" if usable else "failed"
    queue.finish(task_id, status, "；".join(errors)[:1000] or None)


@console_blueprint.post("/audit")
def audit_run():  # type: ignore[no-untyped-def]
    target = (request.form.get("target") or "").strip()
    ancestor = (request.form.get("ancestor") or "").strip()
    username = (request.form.get("username") or "").strip().lower()
    password = (request.form.get("password") or "").strip()
    with_click = request.form.get("click") == "on"
    defense = (request.form.get("defense") or "keep").strip()
    viewport = (request.form.get("viewport") or "desktop").strip()
    enable_signals = request.form.get("signals") == "on"
    scenario = (request.form.get("scenario") or "overlay").strip()
    if scenario == "probe":
        with_click = False
    if scenario == "tap":
        viewport = "mobile"
    trace = request.form.get("trace") == "on"

    browsers = []
    for field in request.form.getlist("browsers"):
        for value in field.split(","):
            name = value.strip()
            if name and name not in browsers:
                browsers.append(name)
    if not browsers:
        installed = _available_browsers()
        browsers = [installed[0]["channel"]] if installed else ["chrome"]
    browsers_raw = ",".join(browsers)

    problem = _validate_inputs(
        target, ancestor, username, defense, with_click, browsers_raw, viewport, scenario
    )
    if problem:
        return _render_form(error=problem, target=target, ancestor=ancestor), 400

    queue = _task_queue()
    from websec_lab.auditor.task_queue import DuplicateTaskError, TaskSubmission

    submission = TaskSubmission(
        fingerprint=_fingerprint(
            target,
            ancestor,
            username,
            defense,
            with_click,
            browsers=tuple(browsers),
            viewport=viewport,
            enable_signals=enable_signals,
            scenario=scenario,
            trace=trace,
        ),
        target=target,
        ancestor=ancestor,
        username=username,
        password=password,
        with_click=with_click,
        defense=defense,
        browsers=tuple(browsers),
        viewport=viewport,
        collect_signals=enable_signals,
        scenario=scenario,
        trace=trace,
    )
    app = current_app._get_current_object()

    def execute_task(task_id, task_queue):
        with app.app_context():
            _execute_audit(task_id, task_queue, password, tuple(browsers), viewport, enable_signals)

    try:
        task_id, _status = queue.submit(submission, execute_task)
    except DuplicateTaskError as exc:
        return (
            _render_form(
                error=f"相同条件的审计正在运行（任务 {exc.active_task_id}），请稍候。",
                target=target,
                ancestor=ancestor,
            ),
            409,
        )

    # Background mode: the page polls /audit/task/<id> (round-2 §2).
    return redirect(url_for("audit_console.audit_form", task_id=task_id))


@console_blueprint.get("/audit/task/<task_id>")
def audit_task_status(task_id: str):  # type: ignore[no-untyped-def]
    """JSON status endpoint for the page's progress poller."""

    if not RUN_ID_PATTERN.fullmatch(task_id):
        return {"error": "invalid_task_id"}, 400
    task = _task_queue().get_task(task_id)
    if task is None:
        return {"error": "not_found"}, 404
    from websec_lab.auditor.task_queue import PHASE_LABELS

    task["phase_label"] = PHASE_LABELS.get(str(task["phase"]), str(task["phase"]))
    return task


@console_blueprint.get("/audit/download/<run_id>/<fmt>")
def audit_download(run_id: str, fmt: str):  # type: ignore[no-untyped-def]
    """Three-format report download (round-2 §3)."""

    if not RUN_ID_PATTERN.fullmatch(run_id) or fmt not in {"html", "json", "md"}:
        abort(404)
    suffix = {"html": "report.html", "json": "report.json", "md": "report.md"}[fmt]
    path = _reports_root() / run_id / suffix
    if not path.is_file():
        abort(404)
    mimetype = {
        "html": "text/html",
        "json": "application/json",
        "md": "text/markdown",
    }[fmt]
    return send_file(path, mimetype=mimetype, as_attachment=True, download_name=suffix)


@console_blueprint.get("/audit/state")
def audit_live_state():  # type: ignore[no-untyped-def]
    """Live victim ledger for the console panel (server-side, token preserved).

    Mirrors what the split-screen demo shows: after a hijacked click, the new
    transfer shows up here on the next poll without opening the victim page.
    The account follows the form input instead of being hardcoded (round-1 §4).
    """

    username = (request.args.get("username") or "alice").strip().lower()
    if username not in KNOWN_USERS:
        return {"error": "invalid_user"}, 400
    try:
        upstream = local_get(
            f"{_victim_origin()}/api/test/state/{username}",
            headers={"X-Websec-Test-Token": _test_token()},
            timeout=4,
        )
    except Exception as exc:  # noqa: BLE001
        return {"error": "victim_unreachable", "detail": type(exc).__name__}, 502
    try:
        payload = upstream.json()
    except ValueError:
        return {"error": "victim_invalid_response"}, 502
    return payload, upstream.status_code


@console_blueprint.get("/audit/<run_id>")
def audit_report(run_id: str):  # type: ignore[no-untyped-def]
    if not RUN_ID_PATTERN.fullmatch(run_id):
        abort(404)
    report_path = _reports_root() / run_id / "report.html"
    if not report_path.is_file():
        abort(404)
    return send_file(report_path, mimetype="text/html")


# ---- round-3 §3: before/after configuration comparison ---------------------


@console_blueprint.post("/audit/compare")
def audit_compare():  # type: ignore[no-untyped-def]
    from websec_lab.auditor.compare import compare_files, comparison_markdown

    before_id = (request.form.get("before") or "").strip()
    after_id = (request.form.get("after") or "").strip()
    for run_id in (before_id, after_id):
        if not RUN_ID_PATTERN.fullmatch(run_id):
            abort(400, description="运行编号格式不正确")

    before_path = _reports_root() / before_id / "report.json"
    after_path = _reports_root() / after_id / "report.json"
    if not before_path.is_file() or not after_path.is_file():
        abort(404, description="其中一份报告不存在")

    comparison = compare_files(before_path, after_path)
    summary_path = _reports_root() / f"compare-{before_id}-{after_id}.md"
    summary_path.write_text(comparison_markdown(comparison), encoding="utf-8")

    return render_template(
        "auditor/compare.html",
        comparison=comparison,
        summary_path=str(summary_path),
        before_id=before_id,
        after_id=after_id,
    )


@console_blueprint.get("/audit/compare/download/<before_id>/<after_id>")
def audit_compare_download(before_id: str, after_id: str):
    from io import BytesIO

    from websec_lab.auditor.compare import compare_files, comparison_markdown

    if not all(RUN_ID_PATTERN.fullmatch(value) for value in (before_id, after_id)):
        abort(404)
    before = _reports_root() / before_id / "report.json"
    after = _reports_root() / after_id / "report.json"
    if not before.is_file() or not after.is_file():
        abort(404)
    content = comparison_markdown(compare_files(before, after)).encode("utf-8")
    return send_file(
        BytesIO(content),
        mimetype="text/markdown",
        as_attachment=True,
        download_name=f"compare-{before_id}-{after_id}.md",
    )


@console_blueprint.get("/audit/evidence/<run_id>/<name>")
def audit_evidence(run_id: str, name: str):
    """Serve only report-referenced screenshots from this app's evidence tree."""
    allowed = {
        "framing_probe.png",
        "clickjacking_before.png",
        "clickjacking_after.png",
        "hijack_points.png",
        "cursor_control.png",
        "cursor_defense.png",
    }
    if not RUN_ID_PATTERN.fullmatch(run_id) or name not in allowed:
        abort(404)
    report_path = _reports_root() / run_id / "report.json"
    if not report_path.is_file():
        abort(404)
    try:
        report = json.loads(report_path.read_text(encoding="utf-8"))
        value = report.get("evidence", {}).get(name)
        if not value:
            abort(404)
        path = Path(value).resolve()
        root = _settings().artifact_dir.resolve()
        if not path.is_relative_to(root) or not path.is_file():
            abort(404)
    except (ValueError, OSError, TypeError):
        abort(404)
    return send_file(path, mimetype="image/png")
