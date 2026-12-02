"""Exercise explicit bank policy changes and isolated classroom defense proof."""

import re
from urllib.parse import urljoin

import pytest
from playwright.sync_api import expect, sync_playwright
from test_audit_console_e2e import CHROMIUM_CHANNELS
from test_audit_console_e2e import console_lab as console_lab

pytestmark = pytest.mark.skipif(not CHROMIUM_CHANNELS, reason="A system browser is required")

PROFILES = {
    "none",
    "xfo-deny",
    "csp-partner-allowlist",
    "confirm-reconfirm",
    "coop-same-origin",
}
TEST_HEADERS = {"X-Websec-Test-Token": "local-lab-only"}


def _bank_profile(page, origins):
    response = page.request.get(origins["victim"] + "/api/test/defense", headers=TEST_HEADERS)
    assert response.ok, response.text()
    return response.json()["profile"]


def _assert_profile_readback(page, origins, expected):
    """Check the bank itself as well as the workbench's response-header snapshot."""
    assert _bank_profile(page, origins) == expected
    snapshot = page.request.get(origins["auditor"] + "/defense/state")
    assert snapshot.ok, snapshot.text()
    state = snapshot.json()
    assert state["ok"] is True and state["snapshot_stable"] is True, state
    assert state["profile"] == expected
    bank = page.request.get(origins["victim"] + "/login")
    assert bank.status == 200
    for header in ("X-Frame-Options", "Content-Security-Policy", "Cross-Origin-Opener-Policy"):
        assert state["headers"][header] == bank.headers.get(header.lower()), state
    xfo = bank.headers.get("x-frame-options", "")
    csp = bank.headers.get("content-security-policy", "")
    if expected == "none":
        assert xfo == "" and "frame-ancestors" not in csp
    elif expected == "xfo-deny":
        assert xfo.upper() == "DENY"
    elif expected == "csp-partner-allowlist":
        assert "frame-ancestors" in csp and origins["partner"] in csp
        assert origins["attacker"] not in csp
        preview = {item["role"]: item["allowed"] for item in state["policy_preview"]}
        assert preview == {"attacker": False, "partner": True}
    return state


def _assert_visible_evidence(page, auditor):
    """A rendered screenshot must load as an image, not just expose a file label."""
    evidence = page.locator("#defense-evidence")
    for kind in ("attack", "legit"):
        article = evidence.locator(f'article[data-kind="{kind}"]')
        expect(article).to_be_visible()
        images = article.locator("img.defense-evidence-image")
        assert images.count() > 0, kind
        for image in images.all():
            image.scroll_into_view_if_needed()
            expect(image).to_be_visible()
            expect(image).to_have_js_property("complete", True)
            assert image.evaluate("image => image.naturalWidth > 0"), image.get_attribute("src")
            response = page.request.get(urljoin(auditor, image.get_attribute("src")))
            assert response.ok and response.headers["content-type"].startswith("image/png")


def test_defense_workbench_applies_policy_and_proves_isolated_csp_comparison(console_lab):
    origins, artifacts = console_lab
    auditor = origins["auditor"]
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(channel=CHROMIUM_CHANNELS[0], headless=True)
        page = browser.new_page(viewport={"width": 1440, "height": 1000})
        errors = []
        mutations = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.on(
            "request",
            lambda request: (
                mutations.append(request.url)
                if request.method == "POST" and request.url == auditor + "/defense/apply"
                else None
            ),
        )
        try:
            original_profile = _bank_profile(page, origins)
            original_state = page.request.get(auditor + "/audit/state?username=alice").json()
            assert original_state["account"]["balance_cents"] == 100_000
            assert original_state["transfers"] == []

            response = page.goto(auditor + "/defense")
            assert response.status == 200
            assert (
                page.locator("iframe").count() == 0
            ), "Manual partner demonstrations must open at top level to preserve CSP ancestry"
            form = page.locator("#defense-profile-form")
            radios = form.locator('input[name="profile"]')
            expect(radios).to_have_count(5)
            assert {radio.get_attribute("value") for radio in radios.all()} == PROFILES
            expect(form).to_contain_text("单次点击对照")
            expect(page.locator("#defense-current")).to_have_attribute(
                "data-profile", original_profile
            )
            assert _bank_profile(page, origins) == original_profile
            assert mutations == [], "Opening the defense page must not apply a strategy"
            page.screenshot(
                path=str(artifacts.parent / "defense-workbench-initial.png"), full_page=True
            )

            # Selection is a draft. Only the explicit apply button changes the bank.
            current = original_profile
            for selected in ("none", "xfo-deny", "csp-partner-allowlist"):
                before_mutations = len(mutations)
                form.locator(f'input[name="profile"][value="{selected}"]').check()
                expect(page.locator("#defense-current")).to_have_attribute("data-profile", current)
                assert _bank_profile(page, origins) == current
                assert len(mutations) == before_mutations
                with page.expect_response(
                    lambda response: response.url == auditor + "/defense/apply"
                    and response.request.method == "POST"
                ) as applied:
                    page.locator("#defense-apply").click()
                assert applied.value.ok, applied.value.text()
                assert applied.value.json()["applied"] is True
                expect(page.locator("#defense-current")).to_have_attribute("data-profile", selected)
                state = _assert_profile_readback(page, origins, selected)
                assert len(mutations) == before_mutations + 1
                if selected == "xfo-deny":
                    expect(page.locator("#defense-headers")).to_contain_text("DENY")
                if selected == "csp-partner-allowlist":
                    expect(page.locator("#defense-headers")).to_contain_text(
                        state["headers"]["Content-Security-Policy"]
                    )
                current = selected

            assert (
                page.request.get(auditor + "/audit/state?username=alice").json() == original_state
            )
            page.locator("#defense-browser").select_option(CHROMIUM_CHANNELS[0])
            with page.expect_response(
                lambda response: response.url == auditor + "/defense/verify"
                and response.request.method == "POST"
            ) as submitted:
                page.locator("#defense-verify").click()
            assert submitted.value.status == 202, submitted.value.text()
            job = submitted.value.json()
            assert job["isolated"] is True and job["total"] == 6
            batch_id = job["batch_id"]
            expect(page.locator("#defense-progress")).to_have_attribute("data-batch-id", batch_id)
            expect(page.locator("#defense-phase")).to_have_text(
                re.compile(r"^(完成|部分完成|失败|执行失败|已取消|已中断|中断)$"), timeout=180_000
            )

            response = page.request.get(auditor + job["status_url"])
            assert response.ok, response.text()
            record = response.json()
            assert record["status"] == "done", record
            assert record["completed"] == record["total"] == 6
            assert record["isolated"] is True
            assert record["selected_profile"] == "csp-partner-allowlist"
            assert record["spec"]["profiles"] == ["none", "csp-partner-allowlist"]
            assert record["spec"]["scenarios"] == ["overlay"]
            rows = {(row["profile"], row["kind"]): row for row in record["rows"]}
            assert set(rows) == {
                (profile, kind)
                for profile in ("none", "csp-partner-allowlist")
                for kind in ("attack", "legit", "normal")
            }
            assert rows[("none", "attack")]["status"] == "confirmed"
            protected = rows[("csp-partner-allowlist", "attack")]
            assert protected["status"] == "blocked"
            assert protected["dynamic_framing"] == "blocked"
            for (profile, kind), row in rows.items():
                triggered = not (profile == "csp-partner-allowlist" and kind == "attack")
                assert row["ok"] is True and row["report_ready"] is True, row
                assert row["errors"] == [] and row["verification_valid"] is True, row
                assert row["business_triggered"] is triggered, row
                assert row["actual_defense"]["name"] == profile
                assert row["origins"]["victim"] != origins["victim"]
                report_response = page.request.get(
                    f"{auditor}/audit/experiments/{batch_id}/case/{row['case_id']}/json"
                )
                assert report_response.ok, report_response.text()
                report = report_response.json()
                click = report["dynamic"]["clickjacking"]
                assert click["sensitive_action_triggered"] is triggered
                assert click["state_before"]["balance_cents"] == 100_000
                assert click["state_after"]["balance_cents"] == 100_000 - 123 * triggered
                delta = click["business_delta"]
                assert delta["attributed_changed"] is triggered
                assert len(delta["attributed_transfers"]) == int(triggered)
                proof = row["business_evidence"]
                raw_after = proof["raw_states"]["state_after"]
                assert raw_after["balance_cents"] == click["state_after"]["balance_cents"]
                assert [item["id"] for item in raw_after["transfers"]] == [
                    item["id"] for item in click["state_after"]["transfers"]
                ]
                assert proof["raw_states"]["business_delta"]["attributed_changed"] is triggered
                assert row["screenshots"], row
                for screenshot in row["screenshots"]:
                    evidence = page.request.get(auditor + screenshot["url"])
                    assert evidence.ok and evidence.headers["content-type"].startswith("image/png")

            expect(page.locator("#defense-result-rows tr[data-profile]")).to_have_count(2)
            expect(page.locator("#defense-result-rows a")).to_have_count(6)
            expect(page.locator(".defense-verify-selection")).to_contain_text("待验证方案")
            expect(page.locator("#defense-result-context")).to_contain_text("已记录方案")
            page.locator("#defense-evidence-profile").select_option("csp-partner-allowlist")
            _assert_visible_evidence(page, auditor)
            assert _bank_profile(page, origins) == "csp-partner-allowlist"
            assert (
                page.request.get(auditor + "/audit/state?username=alice").json() == original_state
            )
            assert (
                len(mutations) == 3
            ), "Comparison runs must not apply an isolated profile to the bank"
            assert f"batch={batch_id}" in page.url
            page.screenshot(
                path=str(artifacts.parent / "defense-workbench-completed.png"), full_page=True
            )

            # The URL restores published proof without silently rerunning the experiment.
            page.reload()
            expect(page.locator("#defense-progress")).to_have_attribute("data-batch-id", batch_id)
            expect(page.locator("#defense-result-rows tr[data-profile]")).to_have_count(2)
            expect(page.locator("#defense-result-rows a")).to_have_count(6)
            expect(page.locator("#defense-current")).to_have_attribute(
                "data-profile", "csp-partner-allowlist"
            )
            _assert_visible_evidence(page, auditor)
            for width in (390, 320):
                page.set_viewport_size({"width": width, "height": 900})
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), width
                page.screenshot(
                    path=str(artifacts.parent / f"defense-workbench-mobile-{width}.png"),
                    full_page=True,
                )
            assert _bank_profile(page, origins) == "csp-partner-allowlist"
            assert (
                page.request.get(auditor + "/audit/state?username=alice").json() == original_state
            )
            assert errors == []
        finally:
            browser.close()


def test_missing_defense_record_clears_restore_state_and_allows_new_verification(console_lab):
    """A deleted historical record must not leave the form permanently locked."""
    origins, _ = console_lab
    auditor = origins["auditor"]
    missing_id = "deadbeefcafe"
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(channel=CHROMIUM_CHANNELS[0], headless=True)
        page = browser.new_page()
        errors, posts = [], []
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.on(
            "request",
            lambda request: posts.append(request.url) if request.method == "POST" else None,
        )
        page.add_init_script(f"sessionStorage.setItem('websec-defense-last-batch', '{missing_id}')")
        page.route(
            auditor + "/defense/verification/" + missing_id,
            lambda route: route.fulfill(status=404, json={"error": "record removed"}),
        )
        try:
            response = page.goto(auditor + "/defense?batch=" + missing_id)
            assert response.status == 200
            expect(page.locator("#defense-phase")).to_have_text("记录不存在")
            expect(page.locator("#defense-progress")).to_have_attribute("data-batch-id", "")
            expect(page.locator("#defense-verify")).to_be_enabled()
            expect(page.locator("#defense-retry")).to_be_hidden()
            assert "batch=" not in page.url
            assert page.evaluate("sessionStorage.getItem('websec-defense-last-batch')") is None
            assert posts == [] and errors == []
        finally:
            browser.close()


def test_transient_progress_failure_retries_the_same_batch_without_resubmitting(console_lab):
    """Inject progress responses only; the first test verifies actual browser evidence."""
    origins, _ = console_lab
    auditor = origins["auditor"]
    batch_id = "abc123def456"
    calls = []
    rows = []
    for profile in ("none", "csp-partner-allowlist"):
        for kind in ("attack", "legit", "normal"):
            triggered = not (profile == "csp-partner-allowlist" and kind == "attack")
            rows.append(
                {
                    "profile": profile,
                    "kind": kind,
                    "case_id": f"c{len(rows) + 1:04d}",
                    "status": "confirmed" if triggered else "blocked",
                    "business_triggered": triggered,
                    "dynamic_framing": "allowed" if triggered else "blocked",
                    "verification_valid": True,
                    "errors": [],
                    "report_ready": False,
                }
            )
    completed = {
        "batch_id": batch_id,
        "status": "done",
        "completed": 6,
        "total": 6,
        "spec": {
            "profiles": ["none", "csp-partner-allowlist"],
            "browsers": [CHROMIUM_CHANNELS[0]],
            "viewports": ["desktop"],
        },
        "rows": rows,
        "selected_profile": "csp-partner-allowlist",
        "scenario": "overlay",
        "isolated": True,
    }

    def progress_response(route):
        calls.append(route.request.url)
        if len(calls) <= 4:
            route.fulfill(status=503, json={"ok": False, "error": "temporary outage"})
        else:
            route.fulfill(status=200, json=completed)

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(channel=CHROMIUM_CHANNELS[0], headless=True)
        page = browser.new_page()
        errors, posts = [], []
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.on(
            "request",
            lambda request: posts.append(request.url) if request.method == "POST" else None,
        )
        page.route(auditor + "/defense/verification/" + batch_id, progress_response)
        try:
            response = page.goto(auditor + "/defense?batch=" + batch_id)
            assert response.status == 200
            expect(page.locator("#defense-retry")).to_be_visible(timeout=12_000)
            expect(page.locator("#defense-phase")).to_have_text("进度读取中断")
            expect(page.locator("#defense-verify")).to_be_disabled()
            assert len(calls) == 4 and f"batch={batch_id}" in page.url
            page.locator("#defense-retry").click()
            expect(page.locator("#defense-phase")).to_have_text("完成")
            expect(page.locator("#defense-progress")).to_have_attribute("data-batch-id", batch_id)
            expect(page.locator("#defense-verify")).to_be_enabled()
            expect(page.locator("#defense-retry")).to_be_hidden()
            expect(page.locator("#defense-cancel")).to_be_hidden()
            expect(page.locator("#defense-result-context")).to_contain_text("已记录方案")
            assert len(calls) == 5
            assert set(calls) == {auditor + "/defense/verification/" + batch_id}
            assert posts == [] and errors == []
        finally:
            browser.close()
