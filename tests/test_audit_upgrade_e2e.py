"""Real browser acceptance for the expanded audit entry points."""

import json
import re
from pathlib import Path

import pytest
from playwright.sync_api import expect, sync_playwright
from test_audit_console_e2e import CHROMIUM_CHANNELS
from test_audit_console_e2e import console_lab as console_lab

pytestmark = pytest.mark.skipif(not CHROMIUM_CHANNELS, reason="A system browser is required")


@pytest.mark.parametrize("scenario", ["clip", "multistep"])
def test_real_scenarios_and_timeline_from_the_form(console_lab, scenario):
    origins, artifacts = console_lab
    auditor = origins["auditor"]
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(channel=CHROMIUM_CHANNELS[0], headless=True)
        page = browser.new_page()
        try:
            page.goto(auditor + "/audit")
            page.locator('[name="scenario"]').select_option(scenario)
            page.locator('[name="defense"]').select_option("none")
            page.locator('[name="browsers"]').select_option(CHROMIUM_CHANNELS[0])
            if scenario == "multistep":
                page.locator('[name="trace"]').check()
            page.get_by_role("button", name="运行审计").click()
            expect(page.locator("#task-phase")).to_have_text(
                re.compile(r"^(完成|部分完成|失败|中断)$"), timeout=90_000
            )
            task_id = page.locator("#task-panel").get_attribute("data-task-id")
            task = page.request.get(f"{auditor}/audit/task/{task_id}").json()
            assert task["status"] == "done", task
            report = page.request.get(f"{auditor}/audit/download/{task['run_id']}/json").json()
            assert report["run_conditions"]["scenario"] == scenario
            assert report["overall"]["verdict"] == "vulnerable"
            steps = report["dynamic"]["clickjacking"]["steps"]
            assert len(steps) == (2 if scenario == "multistep" else 1)
            for step in steps:
                assert step["clicked"] is True and step["aligned"] is True
                assert step["hit_match"] is True
                assert step["observed_target"]["trusted"] is True
                assert step["observed_target"]["selector"] == "#submit"
            delta = report["dynamic"]["clickjacking"]["business_delta"]
            assert len(delta["attributed_transfers"]) == 1
            assert len(delta["attributed_grants"]) == (1 if scenario == "multistep" else 0)
            if scenario == "multistep":
                assert report["dynamic"]["trace_public"] is False
                assert Path(report["dynamic"]["trace_path"]).is_file()
            page.locator("#task-open").click()
            expect(page.locator("#diagnosis-evidence")).to_be_visible()
            events = page.locator(".timeline-select")
            assert events.count() >= 5
            events.last.click()
            expect(page.locator(".timeline-frame:visible")).to_have_count(1)
            assert page.locator(".timeline-select[aria-current='step']").count() == 1
            with page.expect_download() as download:
                page.get_by_role("link", name="下载本次原始证据 JSON").first.click()
            evidence = json.loads(download.value.path().read_text(encoding="utf-8"))
            assert len(evidence["steps"]) == len(steps)
            assert len(evidence["timeline"]) >= 5
            assert "alice-lab" not in json.dumps(evidence)
            page.screenshot(path=str(artifacts.parent / f"audit-{scenario}.png"), full_page=True)
        finally:
            browser.close()


def test_batch_web_form_defense_and_compatibility(console_lab):
    origins, artifacts = console_lab
    auditor = origins["auditor"]
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(channel=CHROMIUM_CHANNELS[0], headless=True)
        page = browser.new_page()
        try:
            page.goto(auditor + "/audit/experiments")
            for name, values in {
                "profiles": {"none", "xfo-deny", "csp-partner-allowlist"},
                "browsers": {CHROMIUM_CHANNELS[0]},
                "scenarios": {"overlay"},
                "viewports": {"desktop"},
                "sources": {"attacker"},
            }.items():
                for option in page.locator(f'[name="{name}"]').all():
                    option.set_checked(option.get_attribute("value") in values)
            page.locator('[name="repeats"]').fill("1")
            page.locator('[name="include_legit"]').check()
            page.locator('[name="include_normal"]').check()
            page.locator('#batch-form button[type="submit"]').click()
            expect(page.locator("#batch-progress")).to_be_visible()
            expect(page.locator("#batch-status")).to_have_text(
                re.compile(r"^(完成|部分完成|执行失败|已取消|已中断)$"), timeout=180_000
            )
            batch_id = page.locator("#batch-progress").get_attribute("data-batch-id")
            record = page.request.get(f"{auditor}/audit/experiments/{batch_id}/status").json()
            assert record["status"] == "done", record
            assert record["completed"] == record["total"] == 9
            rows = {(row["profile"], row["kind"]): row for row in record["rows"]}
            assert rows[("none", "attack")]["business_triggered"] is True
            assert rows[("xfo-deny", "attack")]["business_triggered"] is False
            assert rows[("xfo-deny", "legit")]["business_triggered"] is False
            assert rows[("xfo-deny", "normal")]["business_triggered"] is True
            assert rows[("csp-partner-allowlist", "legit")]["business_triggered"] is True
            for fmt in ("json", "csv", "md"):
                assert page.request.get(f"{auditor}/audit/experiments/{batch_id}/download/{fmt}").ok
            original_state = page.request.get(auditor + "/audit/state?username=alice").json()
            assert original_state["account"]["balance_cents"] == 100000
            assert original_state["transfers"] == []
            plan = page.request.get(
                f"{auditor}/audit/experiments/{batch_id}/defense-plan.json"
            ).json()
            assert plan["eligible_profiles"] == ["csp-partner-allowlist"]
            assert all(item["configuration_matches_tests"] for item in plan["proposals"])
            plan_page = page.request.get(f"{auditor}/audit/experiments/{batch_id}/defense-plan")
            assert plan_page.ok and "YAML" in plan_page.text()
            legal = rows[("csp-partner-allowlist", "legit")]
            response = page.goto(f"{auditor}/audit/experiments/{batch_id}/case/{legal['case_id']}")
            assert response.status == 200
            expect(page.locator(".verdict")).to_contain_text("合法合作方")
            expect(page.locator("#diagnosis-evidence")).to_be_visible()
            page.screenshot(path=str(artifacts.parent / "batch-legit-report.png"), full_page=True)
        finally:
            browser.close()


def test_boundary_form_runs_real_worker_and_serves_evidence(console_lab):
    origins, artifacts = console_lab
    auditor = origins["auditor"]
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(channel=CHROMIUM_CHANNELS[0], headless=True)
        page = browser.new_page()
        try:
            response = page.goto(auditor + "/audit/boundaries")
            assert response.status == 200
            page.locator('[name="suite"]').select_option("framing")
            for option in page.locator('[name="browsers"]').all():
                option.set_checked(option.get_attribute("value") == CHROMIUM_CHANNELS[0])
            page.get_by_role("button", name="运行边界实验").click()
            expect(page.locator("#boundary-progress")).to_be_visible()
            expect(page.locator("#job-status")).to_have_text(
                re.compile(r"^(done|partial|failed|cancelled)$"), timeout=120_000
            )
            identifier = page.locator("#boundary-progress").get_attribute("data-job-id")
            state = page.request.get(f"{auditor}/audit/boundaries/{identifier}/status").json()
            assert state["status"] == "done", state
            assert state["completed"] == state["total"] == 7
            assert all(row["status"] == "pass" for row in state["rows"]), state["rows"]
            for fmt in ("json", "csv"):
                response = page.request.get(
                    f"{auditor}/audit/boundaries/{identifier}/download?format={fmt}"
                )
                assert response.ok
                assert "attachment" in response.headers["content-disposition"]
            page.get_by_role("button", name="查看证据").first.click()
            expect(page.locator("#case-detail")).to_be_visible()
            expect(page.locator("#case-json")).to_contain_text("reference")
            first_id = state["rows"][0]["case_id"]
            image = page.request.get(
                f"{auditor}/audit/boundaries/{identifier}/evidence/{first_id}/framing.png"
            )
            assert image.ok and image.headers["content-type"].startswith("image/png")
            private = page.request.get(
                f"{auditor}/audit/boundaries/{identifier}/evidence/{first_id}/storage_state.json"
            )
            assert private.status == 404
            page.screenshot(path=str(artifacts.parent / "boundary-worker.png"), full_page=True)
        finally:
            browser.close()
