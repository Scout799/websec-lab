"""Real browser evidence links dispatched clicks to observed controls and business state."""

import json
import threading
from contextlib import contextmanager
from pathlib import Path

import pytest
from werkzeug.serving import make_server

from websec_lab.auditor.dynamic.collectors import EvidenceCollector, evidence_url, public_details
from websec_lab.auditor.dynamic.runner import (
    DynamicAuditConfig,
    LoginConfig,
    StateCheckConfig,
    run_dynamic_audit,
)
from websec_lab.auditor.dynamic.session import BrowserSession
from websec_lab.browser import discover_browsers

CHANNELS = [item.channel for item in discover_browsers() if item.channel in {"chrome", "msedge"}]


@contextmanager
def live_target(app):
    server = make_server("127.0.0.1", 0, app, threaded=True)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        yield f"http://127.0.0.1:{server.port}"
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=5)


def config_for(origin, tmp_path, scenario="overlay", trace=False):
    return DynamicAuditConfig(
        target_url=f"{origin}/lab/quick-transfer?lab_run={'a' * 32}",
        clickjacking=True,
        login=LoginConfig(origin, "alice", "alice-lab"),
        state_check=StateCheckConfig(origin, "alice", "test-token"),
        browser_channel=CHANNELS[0],
        scenario=scenario,
        evidence_root=tmp_path / "evidence",
        poll_timeout_s=2,
        trace=trace,
    )


@pytest.mark.skipif(not CHANNELS, reason="A system Chromium browser is required")
@pytest.mark.parametrize("scenario", ["overlay", "clip", "multistep"])
def test_real_click_observations_and_business_records(victim_factory, tmp_path, scenario):
    with live_target(victim_factory()) as origin:
        result = run_dynamic_audit(
            config_for(origin, tmp_path, scenario, trace=scenario == "overlay")
        )
    assert result.errors == [], result.errors
    click = result.clickjacking
    assert click.sensitive_action_triggered is True
    assert len(click.steps) == (2 if scenario == "multistep" else 1)
    for step in click.steps:
        assert step["clicked"] is True and step["aligned"] is True
        assert 0 < step["coordinates"]["x"] < 1280
        assert 0 < step["coordinates"]["y"] < 900
        assert step["hit_test_target"]["basis"] == "pre_click_hit_test"
        assert step["observed_target"]["trusted"] is True
        assert step["observed_target"]["selector"] == "#submit"
        assert step["observed_target"]["frame_url"].startswith(origin + "/lab/")
        assert step["hit_match"] is True
        assert step["after_observation"]["completed"] is True
        assert Path(step["screenshot_before"]).is_file()
        assert Path(step["screenshot_after"]).is_file()
    assert click.business_delta.attributed_transfers[0]["audit_run_id"] == "a" * 32
    if scenario == "multistep":
        assert len(click.business_delta.attributed_grants) == 1
    kinds = [event["kind"] for event in result.timeline]
    assert (
        kinds.index("state_before") < kinds.index("native_click") < kinds.index("business_result")
    )
    assert "document_response" in kinds
    payload = result.as_dict()
    assert "alice-lab" not in json.dumps(payload["timeline"])
    saved = json.loads((Path(result.evidence_dir) / "timeline.json").read_text(encoding="utf-8"))
    assert saved["events"] == payload["timeline"]
    if scenario == "overlay":
        assert Path(result.trace_path).is_file()
        assert result.trace_public is False
        assert result.trace_scope == "local_private"


@pytest.mark.skipif(not CHANNELS, reason="A system Chromium browser is required")
def test_private_trace_failure_keeps_real_business_verdict(victim_factory, tmp_path, monkeypatch):
    def unavailable(self, path):
        raise OSError("private trace disk unavailable")

    monkeypatch.setattr(BrowserSession, "stop_tracing", unavailable)
    with live_target(victim_factory()) as origin:
        result = run_dynamic_audit(config_for(origin, tmp_path, trace=True))
    assert result.errors == []
    assert result.clickjacking.sensitive_action_triggered is True
    assert result.trace_path is None and result.trace_public is False
    assert any("Trace" in warning for warning in result.warnings)


@pytest.mark.skipif(not CHANNELS, reason="A system Chromium browser is required")
def test_confirmation_dom_is_observed_without_guessing_profile(victim_factory, tmp_path):
    with live_target(victim_factory("confirm-reconfirm")) as origin:
        result = run_dynamic_audit(config_for(origin, tmp_path))
    assert result.errors == []
    assert result.clickjacking.sensitive_action_triggered is False
    observed = result.clickjacking.steps[0]["after_observation"]
    assert observed["quick_page"] == "transfer"
    assert observed["confirmation_required"] is True
    assert observed["completed"] is False


@pytest.mark.skipif(not CHANNELS, reason="A system Chromium browser is required")
def test_extra_screenshot_failure_preserves_observed_business(
    victim_factory, tmp_path, monkeypatch
):
    original = EvidenceCollector.screenshot

    def screenshot(self, name):
        if name.endswith("after"):
            raise OSError("test screenshot unavailable")
        return original(self, name)

    monkeypatch.setattr(EvidenceCollector, "screenshot", screenshot)
    with live_target(victim_factory()) as origin:
        result = run_dynamic_audit(config_for(origin, tmp_path))
    assert result.errors == []
    assert result.clickjacking.sensitive_action_triggered is True
    assert result.clickjacking.steps[0]["observed_target"]["selector"] == "#submit"
    assert result.clickjacking.steps[0]["screenshot_after"] is None
    assert any("截图未完成" in warning for warning in result.warnings)


@pytest.mark.skipif(not CHANNELS, reason="A system Chromium browser is required")
def test_missing_click_listener_does_not_fabricate_observation(
    victim_factory, tmp_path, monkeypatch
):
    monkeypatch.setattr(EvidenceCollector, "_on_native_click", lambda *args: None)
    with live_target(victim_factory()) as origin:
        result = run_dynamic_audit(config_for(origin, tmp_path))
    assert result.errors == []
    assert result.clickjacking.sensitive_action_triggered is True
    step = result.clickjacking.steps[0]
    assert step["hit_test_target"]["selector"] == "#submit"
    assert step["observed_target"] is None and step["hit_match"] is None


def test_public_timeline_metadata_redacts_authentication_data():
    url = "https://user:pass@victim.test/action?token=secret&lab_run=abc#password=fragment"
    redacted = evidence_url(url)
    assert "user:pass" not in redacted and "secret" not in redacted and "fragment" not in redacted
    assert "lab_run=abc" in redacted
    nested = public_details({"url": url, "headers": {"Authorization": "Bearer secret"}})
    assert "Bearer secret" not in json.dumps(nested)
