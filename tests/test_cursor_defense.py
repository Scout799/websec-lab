"""Header applicability and the native-pointer correction have separate evidence."""

import copy
import json
from dataclasses import replace
from pathlib import Path

import pytest
from test_audit_scenario_analysis import cursor_evidence as cursor_evidence

from websec_lab.auditor.batch import browser_choices, isolated_lab
from websec_lab.auditor.compare import compare_reports
from websec_lab.auditor.dynamic.runner import StateCheckConfig
from websec_lab.auditor.report import (
    run_combined_audit,
    write_html_report,
    write_json_report,
    write_markdown_report,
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


def corrected_evidence(evidence):
    value = copy.deepcopy(evidence)
    value["controls"].append(
        {
            "kind": "native_pointer",
            "label": "恢复真实光标",
            "defense_enabled": True,
            "fake_cursor_visible": False,
            "cursor_styles": {"stage": "auto", "target": "auto", "decoy": "auto"},
            "decoy_rect": {"x": 400, "y": 380, "width": 100, "height": 50},
            "native_observed": {
                "selector": "#cursor-decoy",
                "trusted": True,
                "coordinates": {"x": 450, "y": 400},
            },
            "passed": True,
        }
    )
    return value


def report_payload(evidence, profile="xfo-deny"):
    return {
        "run_id": "123456abcdef",
        "target_url": "http://127.0.0.1:5100/lab/quick-transfer",
        "run_conditions": {
            "scenario": "cursor",
            "defense_before": profile,
            "defense_after": profile,
        },
        "dynamic": {"scenario_evidence": evidence},
    }


def test_header_profile_and_actual_pointer_correction_are_reported_separately(cursor_evidence):
    evidence = corrected_evidence(cursor_evidence)
    original = copy.deepcopy(evidence)
    view = analyze_scenario(report_payload(evidence))
    assert view["interaction_verified"] is True
    assert view["cursor_defense"]["profile_before"] == "xfo-deny"
    assert view["cursor_defense"]["header_applicable"] is False
    assert view["cursor_defense"]["correction_verified"] is True
    assert evidence == original, "Rendering must not rewrite recorded observations"


@pytest.mark.parametrize(
    "failure",
    ["untrusted", "wrong_target", "wrong_point", "hidden_native", "fake_visible", "not_enabled"],
)
def test_claimed_pass_does_not_replace_native_correction_evidence(cursor_evidence, failure):
    evidence = corrected_evidence(cursor_evidence)
    control = evidence["controls"][-1]
    if failure == "untrusted":
        control["native_observed"]["trusted"] = False
    elif failure == "wrong_target":
        control["native_observed"]["selector"] = "#cursor-target"
    elif failure == "wrong_point":
        control["native_observed"]["coordinates"] = {"x": 100, "y": 100}
    elif failure == "hidden_native":
        control["cursor_styles"]["target"] = "none"
    elif failure == "fake_visible":
        control["fake_cursor_visible"] = True
    else:
        control["defense_enabled"] = False
    assert cursor_native_pointer_verified(evidence) is False
    view = analyze_scenario(report_payload(evidence))
    assert view["cursor_defense"]["correction_verified"] is False
    assert view["controls"][-1]["passed"] is False
    assert evidence["controls"][-1]["passed"] is True


def test_historical_cursor_report_does_not_invent_a_defense_test(cursor_evidence):
    view = analyze_scenario(report_payload(cursor_evidence))
    assert view["cursor_defense"]["correction_recorded"] is False
    assert view["cursor_defense"]["correction_verified"] is None


def test_cursor_comparison_contains_interaction_and_correction_instead_of_blank_business(
    cursor_evidence,
):
    before = report_payload(corrected_evidence(cursor_evidence), "none")
    after = report_payload(corrected_evidence(cursor_evidence), "xfo-deny")
    comparison = compare_reports(before, after)
    rows = {row["item"]: row for row in comparison["rows"]}
    assert rows["防御配置"]["after"] == "xfo-deny"
    assert rows["光标错位的原生命中"]["after"] == "已核验错位"
    assert rows["恢复真实光标对照"]["after"] == "已核验修正"
    assert "余额差值（分）" not in rows


def test_correction_screenshot_routes_are_bound_to_report_and_artifact_root(tmp_path):
    from websec_lab.auditor import create_app

    root = tmp_path / "artifacts"
    report_dir = root / "reports" / "123456abcdef"
    report_dir.mkdir(parents=True)
    image = root / "cursor_defense.png"
    image.write_bytes(b"saved correction screenshot")
    report_json = report_dir / "report.json"
    report_json.write_text(
        json.dumps({"evidence": {"cursor_defense.png": str(image)}}), encoding="utf-8"
    )
    app = create_app(settings=replace(load_settings(), artifact_dir=root))
    client = app.test_client()
    response = client.get("/audit/evidence/123456abcdef/cursor_defense.png")
    assert response.status_code == 200 and response.mimetype == "image/png"
    assert response.data == image.read_bytes()
    assert client.get("/audit/evidence/123456abcdef/cursor_control.png").status_code == 404
    outside = tmp_path / "private.png"
    outside.write_bytes(b"outside")
    report_json.write_text(
        json.dumps({"evidence": {"cursor_defense.png": str(outside)}}), encoding="utf-8"
    )
    assert client.get("/audit/evidence/123456abcdef/cursor_defense.png").status_code == 404


@pytest.mark.skipif(not CHANNELS, reason="A system Chromium browser is required")
@pytest.mark.parametrize("profile", ["none", "xfo-deny"])
def test_full_cursor_audit_keeps_header_context_and_renders_real_correction(profile, tmp_path):
    import requests

    with isolated_lab(load_settings(), profile) as lab:
        victim = lab["origins"]["victim"]
        report = run_combined_audit(
            target_url=victim + "/lab/quick-transfer",
            ancestors=[lab["origins"]["attacker"]],
            probe_origin=lab["origins"]["attacker"],
            scenario="cursor",
            click=True,
            browser_channel=CHANNELS[0],
            state_check=StateCheckConfig(victim, "alice", lab["token"]),
            evidence_root=tmp_path / "evidence",
        )
        assert report.dynamic["errors"] == [], report.dynamic
        assert report.run_conditions["defense_before"] == profile
        assert report.run_conditions["defense_after"] == profile
        assert report.overall["verdict"] == "interaction_hijacked"
        assert report.overall["business_applicable"] is False
        assert report.overall["clickjacking_triggered"] is None
        evidence = report.dynamic["scenario_evidence"]
        assert cursor_misdirection_verified(evidence) is True
        assert cursor_native_pointer_verified(evidence) is True
        assert Path(report.evidence["cursor_defense.png"]).is_file()
        html = write_html_report(report, tmp_path / "report.html").read_text(encoding="utf-8")
        assert 'id="cursor-defense-evidence"' in html
        assert "系统光标恢复、假光标隐藏" in html
        assert "不适用于本页的 CSS 光标错位" in html
        assert "data:image/png;base64," in html
        md = write_markdown_report(report, tmp_path / "report.md").read_text(encoding="utf-8")
        assert "真实光标修正：已核验" in md
        saved = json.loads(
            write_json_report(report, tmp_path / "report.json").read_text(encoding="utf-8")
        )
        assert saved["scenario_analysis"]["cursor_defense"]["correction_verified"] is True
        state = requests.get(
            victim + "/api/test/state/alice",
            headers={"X-Websec-Test-Token": lab["token"]},
            timeout=5,
        ).json()
        assert state["account"]["balance_cents"] == 100000
        assert state["transfers"] == []
