"""Measured scenario geometry and non-business outcomes retain their meaning."""

import copy
import json

import pytest

from websec_lab.auditor import report as reports
from websec_lab.auditor.diagnosis import diagnose_report
from websec_lab.auditor.dynamic.models import (
    ClickjackingResult,
    DynamicAuditResult,
    FrameCheckResult,
)
from websec_lab.auditor.fetch import FetchedResponse
from websec_lab.auditor.headers import HeaderMap
from websec_lab.auditor.report import CombinedReport, run_combined_audit, write_html_report
from websec_lab.auditor.scenario_analysis import (
    analyze_scenario,
    cursor_misdirection_verified,
    window_isolation_verified,
)


@pytest.fixture
def cursor_evidence():
    return {
        "scenario": "cursor",
        "mode": "interaction",
        "kind": "interaction",
        "executed": True,
        "input_kind": "mouse",
        "source_url": "http://127.0.0.1:5200/demo/cursor",
        "interaction_hijacked": True,
        "measurements": {
            "cursor_hidden": True,
            "offset": {"x": 180, "y": 96},
            "real_pointer": {"x": 260, "y": 304},
            "fake_pointer": {"x": 440, "y": 400},
            "decoy_rect": {"x": 400, "y": 380, "width": 100, "height": 50},
            "target_rect": {"x": 220, "y": 284, "width": 100, "height": 50},
            "native_observed": {"selector": "#cursor-target", "trusted": True},
        },
        "controls": [
            {
                "label": "关闭光标位移",
                "passed": True,
                "native_observed": {"selector": "#cursor-decoy", "trusted": True},
            }
        ],
    }


def payload(scenario, evidence=None, steps=None):
    return {
        "run_conditions": {"scenario": scenario},
        "dynamic": {
            "scenario": scenario,
            "scenario_evidence": evidence or {},
            "clickjacking": {
                "clicked": True,
                "steps": steps or [],
                "sensitive_action_triggered": None,
            },
        },
    }


def test_cursor_requires_native_target_and_geometric_misdirection(cursor_evidence):
    assert cursor_misdirection_verified(cursor_evidence)
    view = analyze_scenario(payload("cursor", cursor_evidence))
    assert view["interaction_verified"] is True
    assert view["mode"] == "interaction"
    assert "不产生银行转账" in view["conclusion"]


@pytest.mark.parametrize(
    "change", ["untrusted", "wrong_target", "fake_missed", "zero_offset", "not_executed"]
)
def test_outcome_flag_cannot_replace_cursor_evidence(cursor_evidence, change):
    evidence = copy.deepcopy(cursor_evidence)
    measurements = evidence["measurements"]
    if change == "untrusted":
        measurements["native_observed"]["trusted"] = False
    elif change == "wrong_target":
        measurements["native_observed"]["selector"] = "#cursor-decoy"
    elif change == "fake_missed":
        measurements["fake_pointer"] = {"x": 900, "y": 900}
    elif change == "zero_offset":
        measurements["fake_pointer"] = measurements["real_pointer"]
    else:
        evidence["executed"] = False
    assert evidence["interaction_hijacked"] is True
    assert cursor_misdirection_verified(evidence) is False


def root_step():
    """Match the browser runner's measured structure, including nested controls."""
    return {
        "index": 1,
        "target_url": "http://127.0.0.1:5100/lab/quick-transfer",
        "clicked": True,
        "hit_match": True,
        "input_kind": "mouse",
        "coordinates": {"x": 300, "y": 400},
        "observed_target": {"selector": "#submit", "trusted": True},
        "mechanism": {
            "decoy_rect": {"x": 280, "y": 380, "width": 80, "height": 50},
            "frame_rect": {
                "x": 220,
                "y": 300,
                "width": 300,
                "height": 300,
                "sandbox": None,
                "opacity": 0.01,
            },
            "clip_rect": {"x": 290, "y": 390, "width": 40, "height": 30},
            "scroll_y": 860,
            "scroll_control": {
                "before": {"scroll_y": 0},
                "after": {"scroll_y": 860},
                "wheel_delta_y": 860,
            },
        },
    }


def test_clipping_uses_actual_frame_and_clip_rectangles():
    step = root_step()
    view = analyze_scenario(payload("clip", {"executed": True, "input_kind": "mouse"}, [step]))
    assert all(item["status"] == "observed" for item in view["checks"])
    step["mechanism"]["clip_rect"]["x"] = 700
    changed = analyze_scenario(payload("clip", {}, [step]))
    assert (
        next(item for item in changed["checks"] if item["label"] == "输入位于裁剪窗口内")["status"]
        == "different"
    )


def test_scroll_reads_nested_measured_before_and_after():
    view = analyze_scenario(payload("scroll", {"executed": True}, [root_step()]))
    values = {item["label"]: item["value"] for item in view["metrics"]}
    assert values["滚动前位置"] == "0"
    assert values["滚动后位置"] == "860"
    assert values["实际滚轮输入"] == "860"
    assert (
        next(item for item in view["checks"] if item["label"] == "滚动后再定位")["status"]
        == "observed"
    )


def test_firefox_touchstart_proves_touch_when_click_pointer_type_is_missing():
    step = root_step()
    step["input_kind"] = "touch"
    step["native_input_events"] = [
        {"trusted": True, "event_type": "touchstart", "pointer_type": "touch"}
    ]
    view = analyze_scenario(payload("tap", {"executed": True, "input_kind": "touch"}, [step]))
    assert (
        next(item for item in view["checks"] if item["label"] == "原生触摸输入")["status"]
        == "observed"
    )
    step["native_input_events"][0]["trusted"] = False
    changed = analyze_scenario(payload("tap", {"input_kind": "touch"}, [step]))
    assert (
        next(item for item in changed["checks"] if item["label"] == "原生触摸输入")["status"]
        == "unknown"
    )
    step["observed_target"].update(pointer_type="touch", trusted=False)
    untrusted = analyze_scenario(payload("tap", {"input_kind": "touch"}, [step]))
    assert (
        next(item for item in untrusted["checks"] if item["label"] == "原生触摸输入")["status"]
        == "unknown"
    )


@pytest.mark.parametrize(
    "flags,expected",
    [
        ("allow-forms allow-same-origin", "observed"),
        ("allow-scripts allow-forms", "different"),
        (None, "unknown"),
    ],
)
def test_sandbox_reads_actual_iframe_attribute(flags, expected):
    step = root_step()
    step["mechanism"]["frame_rect"]["sandbox"] = flags
    view = analyze_scenario(payload("bust", {"executed": True}, [step]))
    assert (
        next(item for item in view["checks"] if item["label"] == "沙箱没有允许目标脚本")["status"]
        == expected
    )


def test_unmeasured_geometry_stays_unknown():
    view = analyze_scenario(payload("clip", {"executed": True}, [{"clicked": True}]))
    assert all(check["status"] == "unknown" for check in view["checks"])
    assert view["metrics"][0]["value"] == "未记录"


def window_evidence():
    return {
        "executed": True,
        "scenario": "window",
        "mode": "business",
        "measurements": {
            "first_native_event": {"trusted": True},
            "decoy_closed": True,
            "target_handle_available": False,
            "second_click_performed": False,
        },
    }


def test_window_isolation_requires_observed_sequence():
    evidence = window_evidence()
    assert window_isolation_verified(evidence)
    evidence["measurements"]["second_click_performed"] = True
    assert not window_isolation_verified(evidence)


@pytest.mark.parametrize(
    "second,performed,expected",
    [
        ({"trusted": True, "coordinates": {"x": 400, "y": 300}}, True, "observed"),
        ({"trusted": True, "coordinates": {"x": 420, "y": 310}}, True, "different"),
        (None, False, "unknown"),
        ({"trusted": True, "coordinates": {"x": 400, "y": 300}}, False, "unknown"),
        ({"trusted": False, "coordinates": {"x": 400, "y": 300}}, True, "unknown"),
    ],
)
def test_window_coordinate_check_uses_native_events_not_viewport_size(second, performed, expected):
    evidence = window_evidence()
    evidence["measurements"].update(
        same_client_geometry=True,
        first_native_event={"trusted": True, "coordinates": {"x": 400, "y": 300}},
        second_native_event=second,
        second_click_performed=performed,
    )
    view = analyze_scenario(payload("window", evidence))
    coordinate_check = next(
        item for item in view["checks"] if item["label"] == "两次输入使用同一视口坐标"
    )
    assert coordinate_check["status"] == expected


def combined(monkeypatch, scenario, result):
    target = "http://127.0.0.1:5100/lab/quick-transfer"
    monkeypatch.setattr(
        reports,
        "fetch_response",
        lambda _: FetchedResponse(target, target, 200, HeaderMap({"X-Frame-Options": "DENY"}), ()),
    )
    monkeypatch.setattr(reports, "run_dynamic_audit", lambda _: result)
    return run_combined_audit(
        target, ["http://127.0.0.1:5200"], scenario=scenario, click=True, collect_signals=False
    )


def test_window_business_is_checked_without_a_framing_result(monkeypatch):
    result = DynamicAuditResult(
        run_id="window-test",
        target_url="http://127.0.0.1:5100/lab/quick-transfer",
        scenario="window",
        scenario_evidence={"executed": True},
    )
    result.clickjacking = ClickjackingResult(
        clicked=True, iframe_reloaded=False, sensitive_action_triggered=True
    )
    report = combined(monkeypatch, "window", result)
    assert report.overall["verdict"] == "vulnerable"
    assert report.overall["embedding_applicable"] is False


def test_observed_window_isolation_has_its_own_diagnosis(monkeypatch):
    evidence = window_evidence()
    result = DynamicAuditResult(
        run_id="window-test",
        target_url="http://127.0.0.1:5100/lab/quick-transfer",
        scenario="window",
        scenario_evidence=evidence,
    )
    result.clickjacking = ClickjackingResult(
        clicked=False, iframe_reloaded=False, sensitive_action_triggered=False
    )
    report = combined(monkeypatch, "window", result)
    assert report.overall["verdict"] == "window_isolated"
    assert diagnose_report(report)["cause"] == "window_handle_isolated"


def test_cursor_report_never_calls_demo_event_a_bank_transfer(
    monkeypatch, cursor_evidence, tmp_path
):
    result = DynamicAuditResult(
        run_id="cursor-test",
        target_url="http://127.0.0.1:5100/lab/quick-transfer",
        scenario="cursor",
        scenario_evidence=cursor_evidence,
    )
    result.clickjacking = ClickjackingResult(
        clicked=True, iframe_reloaded=False, sensitive_action_triggered=None
    )
    report = combined(monkeypatch, "cursor", result)
    assert report.overall["verdict"] == "interaction_hijacked"
    assert report.overall["clickjacking_triggered"] is None
    assert report.overall["business_applicable"] is False
    html = write_html_report(report, tmp_path / "cursor.html").read_text(encoding="utf-8")
    assert 'id="scenario-evidence"' in html
    assert "光标劫持 Cursorjacking" in html
    assert "不产生银行转账" in html
    assert "<h2>业务结果</h2>" not in html
    assert "<link" not in html
    saved = report.as_dict()
    assert CombinedReport(**saved).as_dict()["scenario_analysis"]["interaction_verified"] is True


def test_probe_report_records_embedding_without_expected_business(monkeypatch):
    result = DynamicAuditResult(
        run_id="probe-test",
        target_url="http://127.0.0.1:5100/lab/quick-transfer",
        scenario="probe",
        framing=FrameCheckResult(ancestor="http://127.0.0.1:5200", verdict="blocked"),
    )
    report = combined(monkeypatch, "probe", result)
    assert report.overall["verdict"] == "framing_observed"
    assert report.run_conditions["kind"] == "framing"
    assert diagnose_report(report)["cause"] == "framing_probe"


def test_scenario_data_redacts_credentials(cursor_evidence):
    cursor_evidence["source_url"] = (
        "http://user:password@127.0.0.1:5200/demo/cursor?token=secretvalue"
    )
    cursor_evidence["measurements"]["authorization"] = "secretvalue"
    encoded = json.dumps(analyze_scenario(payload("cursor", cursor_evidence)))
    assert "secretvalue" not in encoded
    assert "user:password" not in encoded
