"""Native browser evidence for the existing cursor and window demonstrations."""

import uuid

import pytest
from playwright.sync_api import sync_playwright

from websec_lab.auditor.batch import browser_choices, isolated_lab
from websec_lab.auditor.dynamic.collectors import EvidenceCollector
from websec_lab.auditor.dynamic.runner import DynamicAuditConfig, StateCheckConfig
from websec_lab.auditor.dynamic.session import resolve_browser
from websec_lab.auditor.dynamic.special_scenarios import run_special_scenario
from websec_lab.config import load_settings

CHANNELS = [
    item["channel"] for item in browser_choices() if item["channel"] in {"chrome", "msedge"}
]
pytestmark = pytest.mark.skipif(not CHANNELS, reason="A local Chromium browser is required")


@pytest.mark.parametrize(
    "scenario,profile",
    [
        ("cursor", "none"),
        ("cursor", "xfo-deny"),
        ("window", "none"),
        ("window", "xfo-deny"),
        ("window", "coop-same-origin"),
    ],
)
def test_native_special_scenario_preserves_truthful_evidence(scenario, profile, tmp_path):
    with isolated_lab(load_settings(), profile) as lab, sync_playwright() as playwright:
        resolved = resolve_browser(CHANNELS[0])
        browser = getattr(playwright, resolved.engine).launch(executable_path=resolved.executable)
        context = browser.new_context(viewport={"width": 1280, "height": 900})
        page = context.new_page()
        try:
            victim = lab["origins"]["victim"]
            page.goto(victim + "/login")
            page.locator('[name="username"]').fill("alice")
            page.locator('[name="password"]').fill("alice-lab")
            page.locator('[type="submit"]').click()
            page.wait_for_url(victim + "/dashboard")
            marker = uuid.uuid4().hex
            target = victim + "/lab/quick-transfer?lab_run=" + marker
            config = DynamicAuditConfig(
                target_url=target,
                scenario=scenario,
                state_check=StateCheckConfig(victim, "alice", lab["token"]),
            )
            collector = EvidenceCollector(page, tmp_path / scenario)
            collector.phase = "click"
            result = run_special_scenario(
                page, lab["origins"]["attacker"], target, collector, config
            )
            collector.dump_logs()
            proof = result.scenario_evidence
            assert proof["executed"] is True
            assert proof["scenario"] == scenario
            if scenario == "cursor":
                assert result.sensitive_action_triggered is None
                assert result.business_delta is None
                assert proof["interaction_hijacked"] is True, proof
                assert proof["measurements"]["native_observed"]["trusted"] is True
                assert proof["measurements"]["native_observed"]["selector"] == "#cursor-target"
                assert proof["controls"][0]["passed"] is True
                assert proof["controls"][0]["native_observed"]["selector"] == "#cursor-decoy"
                assert proof["controls"][1]["passed"] is True
                assert proof["controls"][1]["native_observed"]["selector"] == "#cursor-decoy"
                assert proof["controls"][1]["fake_cursor_visible"] is False
                assert proof["business_scope"] == "local_dom_demo_no_bank_transaction"
            elif profile != "coop-same-origin":
                assert result.sensitive_action_triggered is True, proof
                assert proof["measurements"]["first_native_event"]["trusted"] is True
                assert proof["measurements"]["decoy_closed"] is True
                assert proof["measurements"]["second_native_event"]["trusted"] is True
                assert proof["measurements"]["second_native_event"]["selector"] == "#submit"
                assert len(result.business_delta.attributed_transfers) == 1
                assert result.business_delta.attributed_transfers[0]["audit_run_id"] == marker
                assert proof["execution_scope"] == "controlled_browser_window_sequence"
                assert proof["measurements"]["os_window_position_observed"] is False
            else:
                assert result.sensitive_action_triggered is False, proof
                assert proof["measurements"]["first_native_event"]["trusted"] is True
                assert proof["measurements"]["decoy_closed"] is True
                assert proof["measurements"]["target_handle_available"] is False
                assert proof["measurements"]["second_click_performed"] is False
                assert result.business_delta.attributed_transfers == []
            assert result.screenshot_before and result.screenshot_after
            assert collector.timeline
        finally:
            context.close()
            browser.close()


def test_window_target_remains_bound_to_configured_lab(attacker_client):
    assert (
        attacker_client.get("/window-lab?target=https://example.com/lab/quick-transfer").status_code
        == 400
    )
    assert attacker_client.get("/window-lab?target=http://127.0.0.1:5100/login").status_code == 400
    assert attacker_client.get("/window-lab?lab_run=not-a-marker").status_code == 400
