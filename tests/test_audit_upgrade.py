"""Integration of scenario selection, private trace and report diagnosis."""

import json
import time
import uuid
from dataclasses import replace
from urllib.parse import parse_qs, urlsplit

import pytest

from websec_lab.auditor import audit_console as console
from websec_lab.auditor import create_app
from websec_lab.auditor.compare import compare_reports
from websec_lab.auditor.report import CombinedReport, write_html_report
from websec_lab.config import load_settings


@pytest.fixture
def upgraded_app(tmp_path, monkeypatch):
    settings = replace(
        load_settings(),
        artifact_dir=tmp_path / "artifacts",
        log_dir=tmp_path / "logs",
        database_path=tmp_path / "victim.sqlite3",
    )
    monkeypatch.setattr(console, "_current_defense", lambda: "none")
    return create_app(settings=settings, test_config={"TESTING": True})


@pytest.mark.parametrize("scenario", ["overlay", "clip", "multistep"])
def test_scenario_and_trace_reach_the_real_queue(upgraded_app, monkeypatch, scenario):
    calls = []

    def audit(**kwargs):
        calls.append(kwargs)
        report = CombinedReport(run_id=uuid.uuid4().hex[:12], target_url=kwargs["target_url"])
        report.dynamic = {"errors": [], "timeline": []}
        return report

    monkeypatch.setattr(console, "run_combined_audit", audit)
    client = upgraded_app.test_client()
    response = client.post(
        "/audit",
        data={
            "target": "http://127.0.0.1:5100/lab/quick-transfer",
            "ancestor": "http://127.0.0.1:5200",
            "username": "alice",
            "password": "alice-lab",
            "defense": "keep",
            "browsers": "chrome",
            "scenario": scenario,
            "trace": "on",
            "click": "on",
        },
    )
    assert response.status_code == 302
    task_id = parse_qs(urlsplit(response.location).query)["task_id"][0]
    for _ in range(400):
        task = client.get(f"/audit/task/{task_id}").get_json()
        if task["status"] in {"done", "partial", "failed"}:
            break
        time.sleep(0.01)
    assert task["status"] == "done", task
    assert task["scenario"] == scenario and task["trace"] is True
    assert calls[0]["scenario"] == scenario and calls[0]["trace"] is True
    assert "alice-lab" not in json.dumps(task)
    html = client.get(response.location).get_data(as_text=True)
    assert f'value="{scenario}" selected' in html
    assert 'name="trace" checked' in html


def test_invalid_scenario_never_reaches_audit(upgraded_app, monkeypatch):
    monkeypatch.setattr(console, "_apply_defense", lambda *_: pytest.fail("state changed"))
    monkeypatch.setattr(console, "run_combined_audit", lambda **_: pytest.fail("audit ran"))
    response = upgraded_app.test_client().post(
        "/audit",
        data={
            "target": "http://127.0.0.1:5100/lab/quick-transfer",
            "username": "alice",
            "defense": "none",
            "scenario": "unsupported",
        },
    )
    assert response.status_code == 400


def test_dedup_includes_scenario_and_trace():
    args = ("http://127.0.0.1:5100/x", "http://127.0.0.1:5200", "alice", "keep", True)
    fingerprint = console._fingerprint(*args)
    assert fingerprint != console._fingerprint(*args, scenario="clip")
    assert fingerprint != console._fingerprint(*args, trace=True)


def test_comparison_checks_scenario_kind_and_click_mode():
    before = {
        "target_url": "http://127.0.0.1:5100/lab/quick-transfer",
        "run_conditions": {"kind": "attack", "scenario": "overlay", "click_requested": True},
    }
    after = {
        "target_url": before["target_url"],
        "run_conditions": {"kind": "normal", "scenario": "multistep", "click_requested": False},
    }
    comparison = compare_reports(before, after)
    checks = {row["key"]: row["status"] for row in comparison["conditions"]}
    assert comparison["comparable"] is False
    assert all(checks[key] == "mismatch" for key in ("kind", "scenario", "click_requested"))


def test_report_diagnosis_survives_json_roundtrip_and_timeline_is_embedded(tmp_path):
    report = CombinedReport(run_id="abc123abc123", target_url="http://127.0.0.1:5100/x")
    report.dynamic = {
        "errors": [],
        "evidence_dir": str(tmp_path),
        "framing": {"verdict": "blocked", "blocked_by": ["xfo"]},
        "timeline": [
            {
                "id": "e1",
                "phase": "framing",
                "kind": "observation",
                "timestamp": "2026-11-27T00:00:00+00:00",
                "title": "浏览器实际阻断嵌入",
                "details": {"verdict": "blocked"},
            }
        ],
    }
    public = report.as_dict()
    restored = CombinedReport(**public)
    assert restored.as_dict()["diagnosis"]["confidence"] == "observed"
    html = write_html_report(report, tmp_path / "report.html").read_text(encoding="utf-8")
    assert 'id="audit-timeline"' in html
    assert 'id="diagnosis-evidence"' in html
    assert "浏览器实际阻断嵌入" in html
    assert "timeline-select" in html
    assert 'src="http' not in html


def test_timeline_and_step_html_use_the_same_public_redaction_as_downloads(tmp_path):
    report = CombinedReport(run_id="abc123abc123", target_url="http://127.0.0.1:5100/x")
    report.dynamic = {
        "timeline": [{"title": "旧报告记录", "details": {"Authorization": "SECRET_TIMELINE"}}],
        "clickjacking": {"steps": [{"password": "SECRET_STEP"}]},
    }
    html = write_html_report(report, tmp_path / "report.html").read_text(encoding="utf-8")
    assert "SECRET_TIMELINE" not in html
    assert "SECRET_STEP" not in html
    assert "[redacted]" in html
