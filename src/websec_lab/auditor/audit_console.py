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

from websec_lab.auditor.dynamic.runner import LoginConfig, StateCheckConfig
from websec_lab.auditor.report import (
    run_combined_audit,
    write_html_report,
    write_json_report,
    write_markdown_report,
)
from websec_lab.config import LabSettings
from websec_lab.transport import is_lab_https, local_get, local_post

console_blueprint = Blueprint("audit_console", __name__)

RUN_ID_PATTERN = re.compile(r"^[0-9a-f]{6,32}$")
MAX_RECENT = 8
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
        if not directory.is_dir() or not (directory / "report.html").is_file():
            continue
        entries.append(
            {
                "run_id": directory.name,
                "target": _report_field(directory, "target_url"),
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
) -> str | None:
    """Check run conditions BEFORE any state-changing step (round-1 §2)."""

    if not target:
        return "请填写要审计的目标 URL。"
    if not (is_lab_https(target) or target.startswith(("http://127.0.0.1", "http://localhost"))):
        return "审计器只允许本地目标（loopback 或 *.test）。"
    if ancestor and not (
        is_lab_https(ancestor) or ancestor.startswith(("http://127.0.0.1", "http://localhost"))
    ):
        return "嵌入来源必须是本地实验来源（loopback 或 *.test）。"
    if username and username.lower() not in KNOWN_USERS:
        return f"登录账号必须是本地测试账户之一：{'、'.join(KNOWN_USERS)}。"
    if defense not in DEFENSE_CHOICES:
        return f"未知防御档位：{defense}"
    if with_click and not username:
        return "包含坐标点击测试时需要填写登录账号。"
    if browsers_raw:
        for name in browsers_raw.split(","):
            if name.strip() not in AVAILABLE_BROWSERS:
                return f"不支持的浏览器：{name.strip()}（可选：chrome、msedge、firefox）"
    if viewport not in VIEWPORT_CHOICES:
        return f"未知视口类型：{viewport}"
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
        error=error,
    )


def _available_browsers() -> list[dict[str, str]]:
    """Browsers actually installed on this machine (round-3 §1)."""

    from websec_lab.browser import discover_browsers

    found: dict[str, dict[str, str]] = {}
    for item in discover_browsers():
        if item.channel in AVAILABLE_BROWSERS and item.channel not in found:
            found[item.channel] = {"channel": item.channel, "name": item.name}
    for channel in AVAILABLE_BROWSERS:
        found.setdefault(channel, {"channel": channel, "name": channel})
    return list(found.values())


@console_blueprint.get("/audit")
def audit_form():  # type: ignore[no-untyped-def]
    task_id = (request.args.get("task_id") or "").strip()
    return render_template(
        "auditor/audit.html",
        default_target=_default_target(),
        default_ancestor=_default_ancestor(),
        default_login_origin=_victim_origin(),
        victim_port=_settings().service("victim").port,
        recent=_recent_reports(),
        last_run="",
        active_task_id=task_id if RUN_ID_PATTERN.fullmatch(task_id) else "",
        defense_choices=DEFENSE_CHOICES,
        current_defense=_current_defense(),
        available_browsers=_available_browsers(),
        error=None,
    )


# ---- background task mode (round-2 §2) -------------------------------------


def _task_queue():  # type: ignore[no-untyped-def]
    from websec_lab.auditor.task_queue import get_queue

    return get_queue(_settings().artifact_dir / "auditor-tasks")


def _fingerprint(target: str, ancestor: str, username: str, defense: str, click: bool) -> str:
    import hashlib

    raw = "|".join((target, ancestor, username, defense, "1" if click else "0"))
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


def _execute_audit(  # type: ignore[no-untyped-def]
    task_id: str,
    queue,
    password: str = "",
    browsers=None,
    viewport: str = "desktop",
    enable_signals: bool = False,
) -> None:
    """Worker body: run one combined audit and write the three reports.

    The password arrives via closure (not the SQLite task row) so it is
    never persisted in the state file (round-2 §4 data-minimization).
    """

    task = queue.get_task(task_id)
    if task is None:
        raise RuntimeError("task record vanished")
    target = str(task["target"])
    ancestor = str(task["ancestor"])
    username = str(task["account"])
    defense = str(task["defense"])
    with_click = bool(task["with_click"])

    if defense != "keep":
        queue.set_phase(task_id, "defense")
        problem = _apply_defense(defense)
        if problem:
            raise RuntimeError(problem)

    login = None
    if username and password:
        login = LoginConfig(origin=_victim_origin(), username=username, password=password)
        queue.set_phase(task_id, "login")
    state_check = None
    if with_click:
        state_check = StateCheckConfig(
            victim_origin=_victim_origin(),
            username=username or "alice",
            token=_test_token(),
        )

    # Round-3 §1: run the audit once per selected browser. Each run gets its
    # own report directory (id suffixed when multiple) and its evidence set;
    # a failed browser is recorded and the remaining results stay viewable.
    reports: list = []
    browser_errors: dict[str, str] = {}
    for index, browser_name in enumerate(browsers or ["chrome"]):
        queue.set_phase(task_id, "framing")
        run_target = target
        if enable_signals and state_check is not None:
            marker = uuid.uuid4().hex
            separator = "&" if "?" in target else "?"
            run_target = f"{target}{separator}lab_run={marker}"
        try:
            report = run_combined_audit(
                target_url=run_target,
                ancestors=[ancestor or _default_ancestor()],
                click=with_click,
                login=login,
                state_check=state_check,
                browser_channel=browser_name,
                viewport_profile=viewport,
                probe_origin=(ancestor or None),
            )
            reports.append(report)
        except Exception as exc:  # noqa: BLE001 - keep remaining browsers
            browser_errors[browser_name] = f"{type(exc).__name__}: {exc}"
        if with_click and index < len(browsers or ["chrome"]) - 1:
            queue.set_phase(task_id, "click")

    if not reports:
        detail = "; ".join(f"{name}: {error}" for name, error in browser_errors.items())
        raise RuntimeError(f"所有浏览器均失败：{detail}")

    # Atomic write per report (round-2 §3): temp dir first, rename on success.
    queue.set_phase(task_id, "report")
    write_dirs: list[Path] = []
    for index, report in enumerate(reports):
        suffix = "" if len(reports) == 1 else f"-{report.dynamic['browser'].get('engine', index)}"
        final_dir = _reports_root() / f"{report.run_id}{suffix}"
        tmp_dir = final_dir.parent / f".tmp-{report.run_id}{suffix}"
        tmp_dir.mkdir(parents=True, exist_ok=True)
        write_json_report(report, tmp_dir / "report.json")
        write_markdown_report(report, tmp_dir / "report.md")
        write_html_report(report, tmp_dir / "report.html")
        final_dir.mkdir(parents=True, exist_ok=True)
        for name in ("report.json", "report.md", "report.html"):
            (tmp_dir / name).rename(final_dir / name)
        tmp_dir.rmdir()
        write_dirs.append(final_dir)

    # Multi-browser summaries and per-browser failures surface via the report
    # files; the first successful run id is the task's canonical run id.
    queue.set_run_id(task_id, reports[0].run_id)
    if browser_errors:
        queue.set_phase(task_id, "failed")
        raise RuntimeError("部分浏览器失败：" + json.dumps(browser_errors, ensure_ascii=False))


@console_blueprint.post("/audit")
def audit_run():  # type: ignore[no-untyped-def]
    target = (request.form.get("target") or "").strip()
    ancestor = (request.form.get("ancestor") or "").strip()
    username = (request.form.get("username") or "").strip()
    password = (request.form.get("password") or "").strip()
    with_click = request.form.get("click") == "on"
    defense = (request.form.get("defense") or "keep").strip()
    browsers_raw = (request.form.get("browsers") or "").strip()
    viewport = (request.form.get("viewport") or "desktop").strip()
    enable_signals = request.form.get("signals") == "on"

    browsers = [name.strip() for name in browsers_raw.split(",") if name.strip()] or ["chrome"]

    problem = _validate_inputs(
        target, ancestor, username, defense, with_click, browsers_raw, viewport
    )
    if problem:
        return _render_form(error=problem, target=target, ancestor=ancestor), 400

    queue = _task_queue()
    from websec_lab.auditor.task_queue import DuplicateTaskError, TaskSubmission

    submission = TaskSubmission(
        fingerprint=_fingerprint(
            target, ancestor, username, defense, with_click, ",".join(browsers), viewport
        ),
        target=target,
        ancestor=ancestor,
        username=username,
        password=password,
        with_click=with_click,
        defense=defense,
    )
    try:
        task_id, _status = queue.submit(
            submission,
            lambda tid, q: _execute_audit(tid, q, password, browsers, viewport, enable_signals),
        )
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
