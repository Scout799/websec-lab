"""Meaningful comparisons retain business parameters and expose unequal conditions."""

from copy import deepcopy

import pytest

from websec_lab.auditor.compare import compare_reports, comparison_markdown


def _report():
    return {
        "run_id": "abcdef123456",
        "target_url": "http://127.0.0.1:5100/lab/quick-transfer?amount_cents=123&lab_run=one",
        "run_conditions": {
            "account": "alice",
            "actual_probe_origin": "http://127.0.0.1:5200",
            "browser": {"engine": "chromium", "name": "Chrome", "version": "156"},
            "viewport": {"width": 1280, "height": 900},
        },
        "overall": {"session_status": "logged_in", "clickjacking_triggered": True},
        "dynamic": {
            "clickjacking": {
                "business_delta": {
                    "balance_delta_cents": -123,
                    "new_transfers": [{"id": 9, "recipient": "bob", "amount_cents": 123}],
                    "new_grants": [],
                }
            }
        },
        "evidence": {"framing_probe.png": "evidence/framing_probe.png"},
    }


def test_signal_marker_is_excluded_but_business_parameters_are_preserved():
    before = _report()
    after = deepcopy(before)
    after["target_url"] = before["target_url"].replace("lab_run=one", "lab_run=two")
    comparison = compare_reports(before, after)
    assert comparison["same_target"] is True
    assert comparison["comparable"] is True
    assert comparison["warnings"] == []

    after["target_url"] = after["target_url"].replace("amount_cents=123", "amount_cents=456")
    different_amount = compare_reports(before, after)
    assert different_amount["same_target"] is False
    assert different_amount["comparable"] is False


@pytest.mark.parametrize(
    ("field", "value", "expected_key"),
    [
        ("account", "bob", "account"),
        ("actual_probe_origin", "http://127.0.0.1:5300", "source"),
        ("browser", {"engine": "firefox", "name": "Firefox", "version": "145"}, "browser"),
        ("viewport", {"width": 390, "height": 844}, "viewport"),
    ],
)
def test_incompatible_conditions_are_reported(field, value, expected_key):
    before, after = _report(), _report()
    after["run_conditions"][field] = value
    comparison = compare_reports(before, after)
    checks = {condition["key"]: condition for condition in comparison["conditions"]}
    assert checks[expected_key]["status"] == "mismatch"
    assert comparison["comparable"] is False
    assert comparison["warnings"]


def test_old_report_conditions_remain_unknown():
    old = {"run_id": "old", "target_url": "http://127.0.0.1:5100/login"}
    comparison = compare_reports(old, old)
    assert comparison["same_target"] is True
    assert comparison["comparable"] is None
    assert comparison["differences"] == []
    checks = {condition["key"]: condition for condition in comparison["conditions"]}
    assert checks["browser"]["status"] == "unknown"
    assert checks["account"]["status"] == "unknown"


def test_browser_identity_matches_across_optional_metadata_versions():
    before, after = _report(), _report()
    before["run_conditions"]["browser"] = {
        "name": "Google Chrome",
        "engine": "chromium",
        "version": "156",
    }
    after["run_conditions"]["browser"] = {
        "channel": "chrome",
        "name": "Chrome",
        "version": "156",
        "executable": "elsewhere",
    }
    comparison = compare_reports(before, after)
    assert comparison["comparable"] is True


def test_legacy_firefox_engine_can_match_known_firefox_channel():
    before, after = _report(), _report()
    before["run_conditions"]["browser"] = {"engine": "firefox", "version": "145"}
    after["run_conditions"]["browser"] = {"channel": "firefox", "version": "145"}
    assert compare_reports(before, after)["comparable"] is True


@pytest.mark.parametrize(
    "browser",
    [{"name": "Google Chrome"}, {"engine": "chromium", "version": "156"}],
)
def test_incomplete_browser_identity_is_unknown(browser):
    before, after = _report(), _report()
    before["run_conditions"]["browser"] = browser
    comparison = compare_reports(before, after)
    condition = next(item for item in comparison["conditions"] if item["key"] == "browser")
    assert condition["status"] == "unknown"
    assert comparison["comparable"] is None


def test_business_delta_session_and_screenshot_evidence_are_available():
    before, after = _report(), _report()
    before_delta = before["dynamic"]["clickjacking"]["business_delta"]
    before_delta["attribution_basis"] = "audit_run_id"
    before_delta["attributed_transfers"] = before_delta["new_transfers"]
    after["overall"]["session_status"] = "login_page_embedded"
    after["dynamic"]["clickjacking"]["business_delta"] = {
        "balance_delta_cents": 0,
        "new_transfers": [],
        "new_grants": [],
    }
    comparison = compare_reports(before, after)
    rows = {row["item"]: row for row in comparison["rows"]}
    assert rows["余额差值（分）"] == {"item": "余额差值（分）", "before": "-123", "after": "0"}
    assert "bob" in rows["新增交易记录"]["before"]
    assert rows["嵌入会话状态"]["after"] == "login_page_embedded"
    assert rows["本次业务归因"]["before"] == "audit_run_id"
    assert rows["本次业务归因"]["after"] == "—"
    assert "bob" in rows["关联本次运行的交易"]["before"]
    assert comparison["before"]["screenshots"] == [
        {"name": "framing_probe.png", "path": "evidence/framing_probe.png"}
    ]
    assert comparison["before"]["business_delta"]["new_transfers"][0]["id"] == 9


def test_markdown_escapes_business_text_and_explains_missing_conditions():
    before = _report()
    before["dynamic"]["clickjacking"]["business_delta"]["new_transfers"][0]["note"] = "a|b\nline"
    after = deepcopy(before)
    after["run_conditions"].pop("account")
    text = comparison_markdown(compare_reports(before, after))
    assert "a\\|b" in text
    assert "账号条件缺失" in text
    assert "| 运行条件 | 前 | 后 | 状态 |" in text


def test_missing_targets_are_unknown_instead_of_equal():
    comparison = compare_reports({}, {})
    assert comparison["same_target"] is None
    assert comparison["comparable"] is None
