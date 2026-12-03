"""Manual-demo conclusions must follow this round's records, not any account change."""

import copy
import re

import pytest
from playwright.sync_api import expect, sync_playwright
from test_audit_console_e2e import CHROMIUM_CHANNELS
from test_audit_console_e2e import console_lab as console_lab

pytestmark = pytest.mark.skipif(not CHROMIUM_CHANNELS, reason="A system browser is required")
TOKEN = {"X-Websec-Test-Token": "local-lab-only"}


def state(page, origins):
    response = page.request.get(origins["victim"] + "/api/test/state/alice", headers=TOKEN)
    assert response.ok, response.text()
    return response.json()


def open_demo(page, origins, suffix=""):
    page.goto(origins["victim"] + "/login")
    page.locator("#username").fill("alice")
    page.locator("#password").fill("alice-lab")
    page.locator("#submit").click()
    page.goto(origins["attacker"] + "/demo/classic" + suffix)
    expect(page.locator("#round-status")).to_have_attribute("data-status", "ready")
    marker = page.locator("#stage").get_attribute("data-run-id")
    assert re.fullmatch(r"[a-f0-9]{32}", marker)
    return marker


def native_lure_click(page):
    page.bring_to_front()
    expect(page.frame_locator("#victim-frame").locator("#submit")).to_be_visible()
    page.locator("#decoy-button").scroll_into_view_if_needed()
    button = page.locator("#decoy-button").bounding_box()
    target = page.frame_locator("#victim-frame").locator("#submit").bounding_box()
    x, y = button["x"] + button["width"] / 2, button["y"] + button["height"] / 2
    assert target["x"] <= x <= target["x"] + target["width"]
    assert target["y"] <= y <= target["y"] + target["height"]
    page.mouse.click(x, y)


def test_real_partner_payment_and_late_previous_round_never_confirm_current_attack(console_lab):
    origins, _ = console_lab
    with sync_playwright() as p:
        browser = p.chromium.launch(channel=CHROMIUM_CHANNELS[0], headless=True)
        context = browser.new_context(viewport={"width": 1440, "height": 1000})
        page = context.new_page()
        errors = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        marker = open_demo(page, origins)
        partner = context.new_page()
        partner.goto(origins["partner"] + "/payment")
        partner.frame_locator("#payment-component").locator("#submit").click()
        expect(partner.frame_locator("#payment-component").locator(".quick-done")).to_be_visible()
        expect(page.locator("#balance")).to_have_text("¥998.77")
        expect(page.locator("#attack-banner")).not_to_have_attribute("data-verdict", "confirmed")
        assert state(page, origins)["transfers"][0]["audit_run_id"] is None

        partner.goto(origins["victim"] + "/lab/quick-grant")
        partner.locator("#submit").click()
        expect(partner.locator(".quick-done")).to_be_visible()
        expect(page.locator("#transfer-count")).to_have_text("1 笔交易 · 1 项授权")
        expect(page.locator("#round-status")).to_have_attribute("data-status", "ready")

        native_lure_click(page)
        expect(page.locator("#attack-banner")).to_have_attribute("data-verdict", "confirmed")
        actual = state(page, origins)
        matching = [item for item in actual["transfers"] if item["audit_run_id"] == marker]
        assert len(matching) == 1 and matching[0]["amount_cents"] == 123
        assert actual["account"]["balance_cents"] == 99_754

        page.locator("#new-round-button").click()
        expect(page.locator("#stage")).not_to_have_attribute("data-run-id", marker)
        expect(page.locator("#round-status")).to_have_attribute("data-status", "ready")
        current = page.locator("#stage").get_attribute("data-run-id")
        assert re.fullmatch(r"[a-f0-9]{32}", current)
        # A real delayed action from the old round is still an old action.
        partner.goto(origins["victim"] + "/lab/quick-transfer?lab_run=" + marker)
        partner.locator("#submit").click()
        expect(partner.locator(".quick-done")).to_be_visible()
        expect(page.locator("#balance")).to_have_text("¥996.31")
        expect(page.locator("#attack-banner")).not_to_have_attribute("data-verdict", "confirmed")
        assert page.locator("#stage").get_attribute("data-run-id") == current

        page.bring_to_front()
        page.locator("#defense-select").select_option("xfo-deny")
        expect(page.locator("#stage")).not_to_have_attribute("data-run-id", current)
        expect(page.locator("#round-status")).to_have_attribute("data-status", "ready")
        expect(page.locator("#attack-banner")).to_have_attribute(
            "data-verdict", "policy_prediction"
        )
        expect(page.locator("#attack-banner")).to_contain_text("策略预期")
        expect(page.locator("#attack-banner")).not_to_contain_text("已阻止嵌入")
        # A legitimate top-level payment remains legitimate under XFO, too.
        partner.goto(origins["victim"] + "/lab/quick-transfer")
        partner.locator("#submit").click()
        expect(partner.locator(".quick-done")).to_be_visible()
        expect(page.locator("#balance")).to_have_text("¥995.08")
        expect(page.locator("#attack-banner")).to_have_attribute(
            "data-verdict", "policy_prediction"
        )
        assert errors == []
        browser.close()


def test_state_changes_need_matching_marker_actor_parameters_and_completed_status(console_lab):
    origins, _ = console_lab
    with sync_playwright() as p:
        browser = p.chromium.launch(channel=CHROMIUM_CHANNELS[0], headless=True)
        page = browser.new_page(viewport={"width": 1440, "height": 1000})
        marker = open_demo(page, origins)
        initial = state(page, origins)
        payload = copy.deepcopy(initial)
        page.route("**/demo/api/state**", lambda route: route.fulfill(json=payload))
        expected = {
            "id": 900,
            "sender": "alice",
            "recipient": "bob",
            "amount_cents": 123,
            "status": "completed",
            "audit_run_id": marker,
            "note": "<b>ordinary transaction text</b>",
        }
        rejected = [
            None,  # A balance change alone is not attribution.
            {"audit_run_id": None},
            {"audit_run_id": "b" * 32},
            {"sender": "merchant"},
            {"recipient": "merchant"},
            {"amount_cents": 456},
            {"status": "pending"},
        ]
        for index, mismatch in enumerate(rejected, 1):
            payload = copy.deepcopy(initial)
            payload["account"]["balance_cents"] -= index
            if mismatch is not None:
                payload["transfers"] = [{**expected, **mismatch}]
            expect(page.locator("#balance")).to_have_text(f"¥{(100_000 - index) / 100:.2f}")
            expect(page.locator("#round-status")).to_have_attribute("data-status", "ready")
            expect(page.locator("#attack-banner")).not_to_have_attribute(
                "data-verdict", "confirmed"
            )
        assert page.locator("#transfer-list b").count() == 0
        assert state(page, origins)["transfers"] == []
        browser.close()


@pytest.mark.parametrize("client", [None, "C" * 64])
def test_grant_target_confirms_only_its_own_real_authorization(console_lab, client):
    origins, _ = console_lab
    with sync_playwright() as p:
        browser = p.chromium.launch(channel=CHROMIUM_CHANNELS[0], headless=True)
        page = browser.new_page(viewport={"width": 1440, "height": 1000})
        suffix = "?path=/lab/quick-grant" + ("&client=" + client if client else "")
        marker = open_demo(page, origins, suffix)
        native_lure_click(page)
        expect(page.locator("#attack-banner")).to_have_attribute("data-verdict", "confirmed")
        expect(page.locator("#attack-banner")).to_contain_text("关联授权")
        actual = state(page, origins)
        assert actual["transfers"] == []
        assert len(actual["grants"]) == 1
        assert actual["grants"][0]["audit_run_id"] == marker
        assert actual["grants"][0]["client_name"] == (client[:60] if client else "Lab Partner Demo")
        browser.close()
