"""Adaptive cursor auditing records layout and actual native input together."""

from copy import deepcopy

import pytest
from playwright.sync_api import sync_playwright

from websec_lab.auditor.batch import browser_choices, isolated_lab
from websec_lab.auditor.dynamic.collectors import EvidenceCollector
from websec_lab.auditor.dynamic.runner import DynamicAuditConfig
from websec_lab.auditor.dynamic.session import resolve_browser
from websec_lab.auditor.dynamic.special_scenarios import (
    _cursor_snapshot,
    run_special_scenario,
)
from websec_lab.auditor.scenario_analysis import (
    analyze_scenario,
    cursor_misdirection_verified,
    cursor_native_pointer_verified,
)
from websec_lab.config import load_settings

CHANNELS = [
    item["channel"] for item in browser_choices() if item["channel"] in {"chrome", "msedge"}
]


class SnapshotPage:
    def __init__(self, snapshot):
        self.snapshot = snapshot

    def evaluate(self, _script):
        return deepcopy(self.snapshot)


@pytest.mark.parametrize("value", [None, float("nan"), float("inf"), "12", True])
def test_snapshot_rejects_invalid_adaptive_offset(value):
    page = SnapshotPage({"mode": "adaptive", "ready": True, "offset": {"x": value, "y": 20}})
    with pytest.raises(RuntimeError, match="finite CSS displacement"):
        _cursor_snapshot(page)


def test_snapshot_keeps_ready_layout_when_displacement_is_disabled():
    snapshot = {"mode": "adaptive", "ready": True, "enabled": False, "offset": {"x": 0, "y": 0}}
    assert _cursor_snapshot(SnapshotPage(snapshot)) == snapshot


def test_snapshot_does_not_treat_an_unready_layout_as_observed():
    page = SnapshotPage({"mode": "adaptive", "ready": False, "reason": "insufficient space"})
    with pytest.raises(RuntimeError, match="not ready"):
        _cursor_snapshot(page)


@pytest.mark.skipif(not CHANNELS, reason="A local Chromium browser is required")
@pytest.mark.parametrize(
    "width,height,dpr", [(1280, 900, 1), (390, 900, 1), (320, 700, 1), (640, 800, 2)]
)
def test_cursor_audit_uses_responsive_geometry_and_native_coordinates(tmp_path, width, height, dpr):
    with isolated_lab(load_settings(), "none") as lab, sync_playwright() as playwright:
        resolved = resolve_browser(CHANNELS[0])
        browser = getattr(playwright, resolved.engine).launch(executable_path=resolved.executable)
        context = browser.new_context(
            viewport={"width": width, "height": height}, device_scale_factor=dpr
        )
        page = context.new_page()
        try:
            collector = EvidenceCollector(page, tmp_path / "evidence")
            collector.phase = "click"
            config = DynamicAuditConfig(
                target_url=lab["origins"]["victim"] + "/lab/quick-transfer", scenario="cursor"
            )
            result = run_special_scenario(
                page, lab["origins"]["attacker"], config.target_url, collector, config
            )
            proof = result.scenario_evidence
            measured = proof["measurements"]
            assert measured["positioning_mode"] == "adaptive"
            assert measured["layout_ready"] is True
            assert measured["viewport"]["width"] == width
            assert measured["viewport"]["dpr"] == dpr
            assert measured["real_pointer"] == measured["native_observed"]["coordinates"]
            assert result.steps[0]["coordinates"] == measured["native_observed"]["coordinates"]
            assert measured["native_observed"]["trusted"] is True
            assert cursor_misdirection_verified(proof) is True, proof
            assert proof["controls"][0]["passed"] is True
            assert proof["controls"][0]["displacement_enabled"] is False
            assert cursor_native_pointer_verified(proof) is True, proof
            assert proof["controls"][1]["cursor_styles"] == {
                "stage": "auto",
                "decoy": "auto",
                "target": "auto",
            }
            assert proof["controls"][1]["fake_cursor_visible"] is False
            assert result.sensitive_action_triggered is None
            assert result.business_delta is None
            view = analyze_scenario(
                {
                    "run_conditions": {"scenario": "cursor"},
                    "dynamic": {"scenario_evidence": proof, "clickjacking": result.as_dict()},
                }
            )
            assert {metric["label"] for metric in view["metrics"]} >= {
                "定位方式",
                "运行视口与缩放信息",
            }
        finally:
            context.close()
            browser.close()
