"""Real input and business evidence for the added iframe audit mechanisms."""

import json
from dataclasses import replace
from pathlib import Path

import pytest
from test_audit_timeline import CHANNELS, config_for, live_target

from websec_lab.auditor.dynamic.runner import run_dynamic_audit

pytestmark = pytest.mark.skipif(not CHANNELS, reason="A local Chromium browser is required")


@pytest.mark.parametrize(
    "scenario,profile,triggered",
    [
        ("probe", "none", None),
        ("probe", "xfo-deny", None),
        ("bust", "none", True),
        ("bust", "frame-busting", True),
        ("bust", "frame-busting-hidden", False),
        ("bust", "xfo-deny", False),
        ("scroll", "none", True),
        ("scroll", "xfo-deny", False),
        ("tap", "none", True),
        ("tap", "xfo-deny", False),
    ],
)
def test_real_mechanism_and_policy_controls(victim_factory, tmp_path, scenario, profile, triggered):
    with live_target(victim_factory(profile)) as origin:
        result = run_dynamic_audit(config_for(origin, tmp_path, scenario))
    assert not result.errors, result.errors
    evidence = result.scenario_evidence
    assert evidence["executed"] is True
    assert evidence["scenario"] == scenario
    assert (
        json.loads(
            (Path(result.evidence_dir) / "scenario_evidence.json").read_text(encoding="utf-8")
        )
        == evidence
    )
    if scenario == "probe":
        assert result.clickjacking is None
        assert evidence["mode"] == "framing"
        assert result.framing.verdict == ("blocked" if profile == "xfo-deny" else "allowed")
        assert not any(event["kind"] == "native_click" for event in result.timeline)
        return
    click = result.clickjacking
    assert click.sensitive_action_triggered is triggered
    assert click.business_delta.attribution_basis == "audit_run_id"
    assert len(click.business_delta.attributed_transfers) == int(triggered)
    if triggered:
        assert click.business_delta.attributed_transfers[0]["audit_run_id"] == "a" * 32
    mechanism = click.steps[0]["mechanism"]
    if scenario == "bust":
        assert mechanism["frame_rect"]["sandbox"] == "allow-forms allow-same-origin"
        assert evidence["controls"][0]["clicked"] is False
        assert evidence["controls"][0]["framing"]["verdict"] == result.framing.verdict
    if scenario == "scroll":
        control = mechanism["scroll_control"]
        assert control["before"]["frame_rect"]["display"] == "none"
        assert control["before"]["scroll_y"] == 0
        assert control["after"]["scroll_y"] > 0
        assert control["after"]["scroll_active"] == "true"
        assert control["wheel_delta_y"] > 0
    if scenario == "tap":
        assert result.viewport["profile"] == "mobile"
        assert click.steps[0]["input_kind"] == "touch"
        if triggered:
            inputs = click.steps[0]["native_input_events"]
            assert any(
                event["event_type"] == "touchstart"
                and event["pointer_type"] == "touch"
                and event["trusted"] is True
                for event in inputs
            )


def test_firefox_touch_records_actual_touch_when_available(victim_factory, tmp_path):
    from websec_lab.browser import discover_browsers

    if not any(browser.channel == "firefox" for browser in discover_browsers()):
        pytest.skip("Firefox is not installed")
    with live_target(victim_factory()) as origin:
        config = replace(config_for(origin, tmp_path, "tap"), browser_channel="firefox")
        result = run_dynamic_audit(config)
    assert not result.errors, result.errors
    assert result.clickjacking.sensitive_action_triggered is True
    assert any(
        event.get("pointer_type") == "touch" and event.get("trusted") is True
        for event in result.clickjacking.steps[0]["native_input_events"]
    )
