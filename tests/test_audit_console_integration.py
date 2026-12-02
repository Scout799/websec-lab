"""Exercise valid console submission through the actual background queue."""

import json
import re
import sqlite3
import threading
import time
import uuid
from dataclasses import replace
from urllib.parse import parse_qs, urlsplit

import pytest
from flask import current_app
from werkzeug.datastructures import MultiDict

from websec_lab.auditor import audit_console as console
from websec_lab.auditor import create_app
from websec_lab.auditor.report import CombinedReport
from websec_lab.auditor.task_queue import AuditTaskQueue, DuplicateTaskError, TaskSubmission
from websec_lab.config import load_settings


@pytest.fixture
def app(tmp_path, monkeypatch):
    settings = replace(load_settings(), artifact_dir=tmp_path / "artifacts")
    monkeypatch.setattr(console, "_current_defense", lambda: "none")
    return create_app(settings=settings, test_config={"TESTING": True, "TEST_API_TOKEN": "custom"})


def submission(**updates):
    data = {
        "target": "http://127.0.0.1:5100/lab/quick-transfer?amount_cents=123#details",
        "ancestor": "http://127.0.0.1:5200",
        "username": "alice",
        "password": "alice-lab",
        "defense": "keep",
        "browsers": "chrome",
        "viewport": "desktop",
    }
    data.update(updates)
    return data


def report_for(kwargs, errors=None):
    report = CombinedReport(run_id=uuid.uuid4().hex[:12], target_url=kwargs["target_url"])
    report.dynamic = {"browser": {"engine": kwargs["browser_channel"]}, "errors": errors or []}
    report.overall = {"verdict": "inconclusive" if errors else "protected"}
    return report


def await_task(client, location):
    task_id = parse_qs(urlsplit(location).query)["task_id"][0]
    for _ in range(400):
        task = client.get(f"/audit/task/{task_id}").get_json()
        if task["status"] in {"done", "partial", "failed", "interrupted"}:
            return task
        time.sleep(0.01)
    pytest.fail(f"Task did not complete: {task}")


def test_valid_form_runs_with_app_context_and_downloads(app, monkeypatch):
    calls = []

    def fake_audit(**kwargs):
        assert current_app.config["TEST_API_TOKEN"] == "custom"
        assert console._victim_origin() == "http://127.0.0.1:5100"
        kwargs["progress"]("static")
        kwargs["progress"]("framing")
        calls.append(kwargs)
        return report_for(kwargs)

    monkeypatch.setattr(console, "run_combined_audit", fake_audit)
    client = app.test_client()
    response = client.post("/audit", data=submission())
    assert response.status_code == 302
    task = await_task(client, response.location)
    assert task["status"] == "done", task
    assert len(calls) == 1
    assert calls[0]["probe_origin"] == "http://127.0.0.1:5200"
    assert calls[0]["evidence_root"] == app.config["LAB_SETTINGS"].artifact_dir / "auditor"
    assert "alice-lab" not in json.dumps(task)
    for fmt in ("html", "json", "md"):
        result = client.get(f"/audit/download/{task['run_id']}/{fmt}")
        assert result.status_code == 200
        assert "attachment" in result.headers["Content-Disposition"]
    assert client.get(f"/audit/{task['run_id']}").status_code == 200


def test_actual_multiselect_preserves_all_results(app, monkeypatch):
    calls = []

    def fake_audit(**kwargs):
        calls.append(kwargs["browser_channel"])
        return report_for(kwargs)

    monkeypatch.setattr(console, "run_combined_audit", fake_audit)
    data = MultiDict(submission())
    data.setlist("browsers", ["chrome", "firefox", "chrome"])
    client = app.test_client()
    response = client.post("/audit", data=data)
    assert response.status_code == 302
    task = await_task(client, response.location)
    assert task["status"] == "done", task
    assert calls == ["chrome", "firefox"]
    assert len(task["reports"]) == 2
    for item in task["reports"]:
        assert re.fullmatch(r"[0-9a-f]{12}", item["run_id"])
        assert client.get(f"/audit/{item['run_id']}").status_code == 200
        assert client.get(f"/audit/download/{item['run_id']}/json").status_code == 200


def test_failed_browser_keeps_successful_and_failed_report_links(app, monkeypatch):
    def fake_audit(**kwargs):
        errors = ["browser startup failed"] if kwargs["browser_channel"] == "firefox" else []
        return report_for(kwargs, errors=errors)

    monkeypatch.setattr(console, "run_combined_audit", fake_audit)
    client = app.test_client()
    response = client.post("/audit", data=submission(browsers="chrome,firefox"))
    task = await_task(client, response.location)
    assert task["status"] == "partial"
    assert [row["status"] for row in task["reports"]] == ["done", "failed"]
    for row in task["reports"]:
        assert client.get(f"/audit/{row['run_id']}").status_code == 200


@pytest.mark.parametrize(
    "states,expected",
    [
        (["done"], "done"),
        (["partial"], "partial"),
        (["failed"], "failed"),
        (["done", "partial"], "partial"),
        (["done", "failed"], "partial"),
        (["partial", "failed"], "partial"),
        (["failed", "failed"], "failed"),
    ],
)
def test_explicit_signal_failure_retains_core_report(app, monkeypatch, states, expected):
    channels = ["chrome", "firefox"][: len(states)]
    outcomes = dict(zip(channels, states, strict=True))

    def fake_audit(**kwargs):
        outcome = outcomes[kwargs["browser_channel"]]
        report = report_for(kwargs, errors=["browser unavailable"] if outcome == "failed" else [])
        report.signals = {
            "collection_status": "failed" if outcome == "partial" else "collected_empty",
        }
        if outcome == "partial":
            report.signals["error"] = "signal endpoint unavailable"
        return report

    monkeypatch.setattr(console, "run_combined_audit", fake_audit)
    client = app.test_client()
    response = client.post("/audit", data=submission(browsers=",".join(channels), signals="on"))
    task = await_task(client, response.location)
    assert task["status"] == expected
    assert [item["status"] for item in task["reports"]] == states
    for item in task["reports"]:
        assert item["run_id"]
        assert client.get(f"/audit/{item['run_id']}").status_code == 200
        assert client.get(f"/audit/download/{item['run_id']}/json").status_code == 200
    if "partial" in states:
        assert "signal endpoint unavailable" in task["error"]


def test_business_marker_and_signal_option_are_independent(app, monkeypatch):
    calls = []

    def fake_audit(**kwargs):
        calls.append(kwargs)
        return report_for(kwargs)

    monkeypatch.setattr(console, "run_combined_audit", fake_audit)
    client = app.test_client()
    task = await_task(client, client.post("/audit", data=submission(click="on")).location)
    assert task["status"] == "done"
    parts = urlsplit(calls[0]["target_url"])
    query = parse_qs(parts.query)
    assert re.fullmatch(r"[0-9a-f]{32}", query["lab_run"][0])
    assert query["amount_cents"] == ["123"]
    assert parts.fragment == "details"
    assert calls[0]["collect_signals"] is False
    task = await_task(client, client.post("/audit", data=submission(signals="on")).location)
    assert task["status"] == "done"
    assert calls[1]["click"] is False and calls[1]["collect_signals"] is True
    assert calls[1]["state_check"] is not None


def test_writer_failure_does_not_publish_partial_report(app, monkeypatch):
    monkeypatch.setattr(console, "run_combined_audit", lambda **kwargs: report_for(kwargs))

    def fail_writer(*args):
        raise OSError("disk unavailable")

    monkeypatch.setattr(console, "write_html_report", fail_writer)
    client = app.test_client()
    task = await_task(client, client.post("/audit", data=submission()).location)
    assert task["status"] == "failed"
    assert task["run_id"] is None
    with app.app_context():
        assert console._recent_reports() == []


@pytest.mark.parametrize(
    "url",
    ["http://127.0.0.1.example.com/x", "http://localhost.example.com/x", "http://127.0.0.1:bad/x"],
)
def test_invalid_target_rejected_before_submission(app, url):
    response = app.test_client().post("/audit", data=submission(target=url))
    assert response.status_code == 400


def test_fingerprint_covers_all_run_conditions():
    args = ("http://127.0.0.1:5100/x", "http://127.0.0.1:5200", "alice", "keep", False)
    initial = console._fingerprint(*args)
    assert initial != console._fingerprint(*args, browsers=("firefox",))
    assert initial != console._fingerprint(*args, viewport="mobile")
    assert initial != console._fingerprint(*args, enable_signals=True)
    assert console._fingerprint(*args, browsers=("chrome", "firefox")) == console._fingerprint(
        *args, browsers=("firefox", "chrome")
    )


def test_queued_duplicate_is_rejected(tmp_path):
    queue = AuditTaskQueue(tmp_path / "queue.sqlite3")
    blocked = threading.Event()
    first_running = threading.Event()

    def first(task_id, task_queue):
        first_running.set()
        blocked.wait(5)

    first_submission = TaskSubmission(
        "first", "http://localhost/x", "http://localhost:2", "alice", "secret", False, "keep"
    )
    queued_submission = replace(first_submission, fingerprint="queued")
    queue.submit(first_submission, first)
    assert first_running.wait(2)
    try:
        queue.submit(queued_submission, lambda *_: None)
        with pytest.raises(DuplicateTaskError):
            queue.submit(queued_submission, lambda *_: None)
    finally:
        blocked.set()


def test_legacy_queue_schema_gets_additive_fields(tmp_path):
    path = tmp_path / "tasks.sqlite3"
    with sqlite3.connect(path) as db:
        db.execute("""CREATE TABLE tasks (
            task_id TEXT PRIMARY KEY,status TEXT NOT NULL,phase TEXT NOT NULL DEFAULT 'queued',
            fingerprint TEXT NOT NULL,target TEXT NOT NULL,
            ancestor TEXT NOT NULL,account TEXT NOT NULL,
            defense TEXT NOT NULL,with_click INTEGER NOT NULL DEFAULT 0,run_id TEXT,error TEXT,
            started_at TEXT,finished_at TEXT,created_at TEXT NOT NULL DEFAULT '')""")
        db.execute(
            "INSERT INTO tasks (task_id,status,fingerprint,target,ancestor,account,defense) VALUES ('abcdef123456','done','x','http://localhost/x','http://localhost:2','alice','keep')"
        )
    queue = AuditTaskQueue(path)
    task = queue.get_task("abcdef123456")
    assert task["status"] == "done"
    assert task["browsers"] == ["chrome"] and task["reports"] == []


def test_compare_entry_download_and_evidence_scope(app, monkeypatch, tmp_path):
    monkeypatch.setattr(console, "run_combined_audit", lambda **kwargs: report_for(kwargs))
    client = app.test_client()
    before = await_task(client, client.post("/audit", data=submission()).location)["run_id"]
    after = await_task(client, client.post("/audit", data=submission(viewport="mobile")).location)[
        "run_id"
    ]
    page = client.get("/audit").get_data(as_text=True)
    assert 'name="before"' in page and 'name="after"' in page
    assert client.post("/audit/compare", data={"before": before, "after": after}).status_code == 200
    assert client.get(f"/audit/compare/download/{before}/{after}").status_code == 200
    assert client.get(f"/audit/evidence/{before}/storage_state.json").status_code == 404
    root = app.config["LAB_SETTINGS"].artifact_dir
    path = root / "reports" / before / "report.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    external = tmp_path / "outside.png"
    external.write_bytes(b"outside")
    data["evidence"] = {"framing_probe.png": str(external)}
    path.write_text(json.dumps(data), encoding="utf-8")
    assert client.get(f"/audit/evidence/{before}/framing_probe.png").status_code == 404
