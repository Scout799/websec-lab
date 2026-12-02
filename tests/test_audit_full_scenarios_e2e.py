"""Every advertised scene runs from the audit UI into its own observed report."""

import json
import re

import pytest
from playwright.sync_api import expect, sync_playwright
from test_audit_console_e2e import CHROMIUM_CHANNELS
from test_audit_console_e2e import console_lab as console_lab

pytestmark = pytest.mark.skipif(not CHROMIUM_CHANNELS, reason="A system browser is required")


@pytest.mark.parametrize(
    "scenario",
    ["probe", "overlay", "clip", "multistep", "bust", "scroll", "tap", "cursor", "window"],
)
def test_advertised_scene_from_form_to_report(console_lab, scenario):
    origins, artifacts = console_lab
    auditor = origins["auditor"]
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(channel=CHROMIUM_CHANNELS[0], headless=True)
        page = browser.new_page(viewport={"width": 1440, "height": 1000})
        try:
            page.goto(auditor + "/audit")
            assert page.locator('[name="scenario"] option').count() == 9
            page.locator('[name="scenario"]').select_option(scenario)
            page.locator('[name="browsers"]').select_option(CHROMIUM_CHANNELS[0])
            page.locator('[name="defense"]').select_option("none")
            if scenario == "tap":
                expect(page.locator('select[name="viewport"]')).to_have_value("mobile")
            if scenario == "probe":
                expect(page.locator('[name="click"]')).not_to_be_checked()
            page.get_by_role("button", name="运行审计").click()
            expect(page.locator("#task-phase")).to_have_text(
                re.compile(r"^(完成|部分完成|失败|中断)$"), timeout=90_000
            )
            task_id = page.locator("#task-panel").get_attribute("data-task-id")
            task = page.request.get(f"{auditor}/audit/task/{task_id}").json()
            assert task["status"] == "done", task
            report = page.request.get(f"{auditor}/audit/download/{task['run_id']}/json").json()
            assert report["run_conditions"]["scenario"] == scenario
            assert report["dynamic"]["errors"] == []
            scene = report["scenario_analysis"]
            assert scene["scenario"] == scenario and scene["executed"] is True, scene
            if scenario == "cursor":
                assert report["overall"]["verdict"] == "interaction_hijacked", report["overall"]
                assert report["dynamic"]["clickjacking"]["sensitive_action_triggered"] is None
                assert scene["interaction_verified"] is True
            elif scenario == "probe":
                assert report["overall"]["verdict"] == "framing_observed"
                assert report["dynamic"]["clickjacking"] is None
            else:
                assert report["overall"]["verdict"] == "vulnerable", report["overall"]
                click = report["dynamic"]["clickjacking"]
                assert click["sensitive_action_triggered"] is True
                assert len(click["business_delta"]["attributed_transfers"]) == 1
            assert scene["checks"], scene
            for check in scene["checks"]:
                if (
                    scenario == "bust"
                    and check["label"] == "逐步核对实际命中"
                    and not report["dynamic"]["clickjacking"]["steps"][0].get("observed_target")
                ):
                    # The sandbox can suppress the in-frame event recorder while
                    # its native form POST still produces a verified bank record.
                    assert check["status"] == "unknown", check
                else:
                    assert check["status"] == "observed", check
            page.locator("#task-open").click()
            expect(page.locator("#scenario-evidence")).to_be_visible()
            expect(page.locator("#scenario-evidence")).to_contain_text(scene["label"])
            page.locator("#scenario-evidence").screenshot(
                path=str(artifacts.parent / f"scene-{scenario}.png")
            )
            for width in (1440, 390):
                page.set_viewport_size({"width": width, "height": 900})
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), (
                    scenario,
                    width,
                )
            with page.expect_download() as download:
                page.get_by_role("link", name="下载本次原始证据 JSON").first.click()
            proof = json.loads(download.value.path().read_text(encoding="utf-8"))
            assert proof["scenario_evidence"]["scenario"] == scenario
            assert "alice-lab" not in json.dumps(proof)
        finally:
            browser.close()
