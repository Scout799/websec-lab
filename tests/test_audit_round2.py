"""Round-2 regressions: task queue, report downloads, evidence retention,
and candidate-control snapshots."""

import json
import threading
import time
from pathlib import Path

import pytest
from flask.testing import FlaskClient

from websec_lab.auditor.task_queue import (
    PHASE_LABELS,
    AuditTaskQueue,
    DuplicateTaskError,
    TaskSubmission,
)
from websec_lab.config import load_settings

# ---- task queue (R2-2) ------------------------------------------------------


@pytest.fixture
def queue(tmp_path: Path) -> AuditTaskQueue:
    return AuditTaskQueue(tmp_path / "tasks.sqlite3")


def _submission(**overrides) -> TaskSubmission:
    base = dict(
        fingerprint="fp-1",
        target="http://127.0.0.1:5100/lab/quick-transfer",
        ancestor="http://127.0.0.1:5200",
        username="alice",
        password="alice-lab",
        with_click=True,
        defense="keep",
    )
    base.update(overrides)
    return TaskSubmission(**base)


def test_submit_creates_queued_task(queue: AuditTaskQueue) -> None:
    task_id, status = queue.submit(_submission(), lambda tid, q: None)
    assert status == "queued"
    # The worker is async: by the time we read the row it may already be
    # running or done — both are valid; it must exist and never be failed.
    for _ in range(100):
        task = queue.get_task(task_id)
        if task and task["status"] == "done":
            break
        time.sleep(0.05)
    task = queue.get_task(task_id)
    assert task is not None
    assert task["status"] in {"queued", "running", "done"}
    assert task["target"].endswith("/lab/quick-transfer")
    # Password must never reach the persisted state file.
    assert "alice-lab" not in json.dumps(task)


def test_duplicate_fingerprint_is_rejected(queue: AuditTaskQueue) -> None:
    blocked = threading.Event()

    def slow_executor(tid, q):  # type: ignore[no-untyped-def]
        blocked.wait(5)

    task_id, _ = queue.submit(_submission(), slow_executor)
    for _ in range(50):
        task = queue.get_task(task_id)
        if task and task["status"] == "running":
            break
        time.sleep(0.05)
    with pytest.raises(DuplicateTaskError):
        queue.submit(_submission(), lambda tid, q: None)
    blocked.set()
    time.sleep(0.2)


def test_different_fingerprints_both_run(queue: AuditTaskQueue) -> None:
    done: list[str] = []

    def executor(tid, q):  # type: ignore[no-untyped-def]
        done.append(tid)

    queue.submit(_submission(fingerprint="fp-a"), executor)
    queue.submit(_submission(fingerprint="fp-b"), executor)
    for _ in range(100):
        if len(done) == 2:
            break
        time.sleep(0.05)
    assert len(done) == 2


def test_failure_is_recorded(queue: AuditTaskQueue) -> None:
    def broken(tid, q):  # type: ignore[no-untyped-def]
        raise RuntimeError("victim unreachable")

    task_id, _ = queue.submit(_submission(), broken)
    for _ in range(100):
        task = queue.get_task(task_id)
        if task and task["status"] == "failed":
            break
        time.sleep(0.05)
    task = queue.get_task(task_id)
    assert task is not None
    assert task["status"] == "failed"
    assert "victim unreachable" in str(task["error"])


def test_phases_are_recorded(queue: AuditTaskQueue) -> None:
    phases: list[str] = []

    def executor(tid, q):  # type: ignore[no-untyped-def]
        for phase in ("defense", "login", "framing", "click", "report"):
            q.set_phase(tid, phase)
            phases.append(phase)

    task_id, _ = queue.submit(_submission(), executor)
    for _ in range(100):
        task = queue.get_task(task_id)
        if task and task["status"] == "done":
            break
        time.sleep(0.05)
    task = queue.get_task(task_id)
    assert task is not None
    assert task["phase"] == "done"
    assert len(phases) == 5


def test_restart_marks_running_as_interrupted(tmp_path: Path) -> None:
    blocked = threading.Event()
    queue = AuditTaskQueue(tmp_path / "tasks.sqlite3")
    task_id, _ = queue.submit(_submission(), lambda tid, q: blocked.wait(5))
    # Wait until the worker actually entered the running state.
    for _ in range(100):
        task = queue.get_task(task_id)
        if task and task["status"] == "running":
            break
        time.sleep(0.05)
    assert task and task["status"] == "running"

    # A fresh queue instance (new process) must recover the stale row.
    AuditTaskQueue(tmp_path / "tasks.sqlite3")
    fresh = AuditTaskQueue(tmp_path / "tasks.sqlite3")
    task = fresh.get_task(task_id)
    assert task is not None
    assert task["status"] == "interrupted"
    blocked.set()
    time.sleep(0.2)


def test_phase_labels_cover_all_statuses() -> None:
    for key in (
        "queued",
        "validate",
        "defense",
        "login",
        "framing",
        "click",
        "hijack_points",
        "report",
        "done",
        "failed",
        "interrupted",
    ):
        assert key in PHASE_LABELS


# ---- console endpoints (R2-2/R2-3) ------------------------------------------


@pytest.fixture
def console_client() -> FlaskClient:
    from websec_lab.auditor import create_app as create_auditor_app

    app = create_auditor_app(test_config={"TESTING": True})
    return app.test_client()


def test_task_status_endpoint_rejects_bad_ids(console_client: FlaskClient) -> None:
    assert console_client.get("/audit/task/NOT-HEX").status_code == 400
    assert console_client.get("/audit/task/abcdefabcdef").status_code == 404


def test_download_endpoint_rejects_unknown(console_client: FlaskClient) -> None:
    assert console_client.get("/audit/download/abcdefabcdef/html").status_code == 404
    assert console_client.get("/audit/download/abcdefabcdef/pdf").status_code == 404


def test_form_accepts_task_id_and_renders_panel(console_client: FlaskClient) -> None:
    page = console_client.get("/audit?task_id=abcdefabcdef")
    body = page.get_data(as_text=True)
    assert 'data-task-id="abcdefabcdef"' in body
    assert 'id="task-phase"' in body
    assert 'id="task-dl-json"' in body


def test_download_serves_report_files(console_client: FlaskClient, tmp_path: Path) -> None:
    from websec_lab.auditor import create_app as create_auditor_app
    from websec_lab.auditor.report import CombinedReport, write_html_report

    settings = load_settings()
    app = create_auditor_app(settings=settings, test_config={"TESTING": True})
    report = CombinedReport(run_id="abc123def456", target_url="http://127.0.0.1:5100/x")
    report.run_conditions = {"target_url": "http://127.0.0.1:5100/x"}
    out = settings.artifact_dir / "reports" / report.run_id
    out.mkdir(parents=True, exist_ok=True)
    write_html_report(report, out / "report.html")
    (out / "report.json").write_text("{}", encoding="utf-8")
    (out / "report.md").write_text("# r", encoding="utf-8")

    client = app.test_client()
    html = client.get("/audit/download/abc123def456/html")
    assert html.status_code == 200
    assert "attachment" in html.headers.get("Content-Disposition", "")


# ---- evidence retention (R2-4) ----------------------------------------------


def test_key_documents_survive_network_cap(tmp_path: Path) -> None:
    """Documents keep being recorded after the ordinary log hits its cap."""

    from websec_lab.auditor.dynamic.collectors import EvidenceCollector

    class FakePage:
        url = "http://probe.test/x"

        def on(self, *_args) -> None:
            pass

    collector = EvidenceCollector(page=FakePage(), evidence_dir=tmp_path)

    class FakeRequest:
        method = "GET"
        resource_type = "script"

    class FakeResponse:
        url = "http://probe.test/static.js"
        status = 200
        request = FakeRequest()

        def headers_array(self):
            return []

    for _ in range(350):
        collector._on_response(FakeResponse())

    assert collector.network_truncated is True
    assert len(collector.network) == 300  # capped
    collector.dump_logs()

    payload = json.loads((tmp_path / "network_log.json").read_text(encoding="utf-8"))
    assert payload["truncated"] is True
    assert "截断" in payload["truncation_note"]


def test_key_documents_redact_cookie_values(tmp_path: Path) -> None:
    from websec_lab.auditor.dynamic.collectors import EvidenceCollector

    class FakePage:
        url = "http://probe.test/x"

        def on(self, *_args) -> None:
            pass

    collector = EvidenceCollector(page=FakePage(), evidence_dir=tmp_path)

    class FakeRequest:
        method = "GET"
        resource_type = "document"

    class FakeResponse:
        url = "http://127.0.0.1:5100/lab/quick-transfer"
        status = 200
        request = FakeRequest()

        def headers_array(self):
            return [
                {"name": "X-Frame-Options", "value": "DENY"},
                {"name": "Set-Cookie", "value": "websec_victim_session=SECRET123; HttpOnly"},
            ]

    collector._on_response(FakeResponse())
    collector.dump_logs()

    payload = json.loads((tmp_path / "key_documents.json").read_text(encoding="utf-8"))
    raw = json.dumps(payload)
    assert "SECRET123" not in raw
    assert payload["documents"][0]["headers"]["x-frame-options"] == ["DENY"]
    assert payload["documents"][0]["set_cookie_present"] is True


# ---- candidate controls (R2-1) -----------------------------------------------


def test_hijack_scan_records_basis_and_filters(tmp_path: Path) -> None:
    """The scan script must record WHY each point was picked."""

    import pytest

    from websec_lab.browser import discover_browsers

    chromium = [item for item in discover_browsers() if item.channel in {"chrome", "msedge"}]
    if not chromium:
        pytest.skip("No local Chromium-family browser installed")

    from playwright.sync_api import sync_playwright

    from websec_lab.auditor.hijack_points import scan_hijackable_elements

    html = """
    <html><body>
      <form action="/x">
        <input type="text" name="q">
        <button type="submit" id="pay">确认转账</button>
      </form>
      <a href="/y" id="link1">普通链接</a>
      <button disabled id="dead">禁用按钮</button>
    </body></html>
    """
    with sync_playwright() as pw:
        browser = pw.chromium.launch(
            executable_path=str(chromium[0].executable_path), headless=True
        )
        page = browser.new_page()
        page.set_content(html)
        points = scan_hijackable_elements(page)
        browser.close()

    by_id = {point["selector"]: point for point in points}
    pay = by_id.get("#pay")
    assert pay is not None
    assert pay["risk"] == "high"
    assert "sensitive_text" in pay["basis"]
    assert "form_submit" in pay["basis"]
    assert pay["in_viewport"] is True
    assert pay["disabled"] is False
    # Disabled buttons must be filtered out entirely.
    assert not any("#dead" in sel for sel in by_id)
