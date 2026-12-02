"""Scenario integration keeps interaction/framing results out of business claims."""

import time
import uuid
from contextlib import contextmanager
from dataclasses import replace
from urllib.parse import parse_qs, urlsplit

import pytest
from test_audit_upgrade import upgraded_app as upgraded_app

from websec_lab.auditor import audit_console as console
from websec_lab.auditor import batch
from websec_lab.auditor.batch import BatchSpec, summarize
from websec_lab.auditor.benchmarks import reference_for_case
from websec_lab.auditor.evaluation import evaluate_cases
from websec_lab.auditor.report import CombinedReport
from websec_lab.auditor.scenarios import SCENARIOS
from websec_lab.cli import build_parser
from websec_lab.config import load_settings

ALL_SCENARIOS = {
    "probe",
    "overlay",
    "clip",
    "multistep",
    "bust",
    "scroll",
    "tap",
    "cursor",
    "window",
}


def test_all_entries_share_registry_and_cli(upgraded_app):
    assert set(SCENARIOS) == set(batch.SCENARIOS) == ALL_SCENARIOS
    html = upgraded_app.test_client().get("/audit").get_data(as_text=True)
    parser = build_parser()
    for scenario in ALL_SCENARIOS:
        assert f'value="{scenario}"' in html
        parsed = parser.parse_args(
            ["audit-report", "http://127.0.0.1:5100/lab/quick-transfer", "--scenario", scenario]
        )
        assert parsed.scenario == scenario


@pytest.mark.parametrize(
    "scenario,click,viewport", [("probe", False, "desktop"), ("tap", True, "mobile")]
)
def test_effective_input_mode_reaches_persistent_task(
    upgraded_app, monkeypatch, scenario, click, viewport
):
    calls = []

    def audit(**kwargs):
        calls.append(kwargs)
        report = CombinedReport(uuid.uuid4().hex[:12], kwargs["target_url"])
        report.dynamic = {"errors": []}
        return report

    monkeypatch.setattr(console, "run_combined_audit", audit)
    client = upgraded_app.test_client()
    response = client.post(
        "/audit",
        data={
            "target": "http://127.0.0.1:5100/lab/quick-transfer",
            "ancestor": "http://127.0.0.1:5200",
            "username": "alice",
            "password": "alice-lab",
            "click": "on",
            "defense": "keep",
            "viewport": "desktop",
            "scenario": scenario,
            "browsers": "chrome",
        },
    )
    assert response.status_code == 302
    task_id = parse_qs(urlsplit(response.location).query)["task_id"][0]
    deadline = time.monotonic() + 6
    while time.monotonic() < deadline:
        task = client.get(f"/audit/task/{task_id}").get_json()
        if task["status"] in {"done", "partial", "failed"}:
            break
        time.sleep(0.01)
    assert task["status"] == "done", task
    assert task["with_click"] == int(click) and task["viewport"] == viewport
    assert calls[0]["click"] is click and calls[0]["viewport_profile"] == viewport


@pytest.mark.parametrize(
    "scenario,ancestor,viewport",
    [
        ("cursor", "http://127.0.0.1:5300", "desktop"),
        ("window", "http://127.0.0.1:5300", "desktop"),
        ("cursor", "http://127.0.0.1:5200", "mobile"),
        ("window", "http://127.0.0.1:5200", "mobile"),
    ],
)
def test_special_constraints_are_checked_before_mutation(
    upgraded_app, monkeypatch, scenario, ancestor, viewport
):
    monkeypatch.setattr(console, "_apply_defense", lambda *_: pytest.fail("configuration changed"))
    monkeypatch.setattr(console, "run_combined_audit", lambda **_: pytest.fail("browser started"))
    response = upgraded_app.test_client().post(
        "/audit",
        data={
            "target": "http://127.0.0.1:5100/lab/quick-transfer",
            "ancestor": ancestor,
            "username": "alice",
            "password": "alice-lab",
            "click": "on",
            "defense": "none",
            "scenario": scenario,
            "viewport": viewport,
        },
    )
    assert response.status_code == 400


def test_batch_requires_explicit_compatible_input_conditions(monkeypatch):
    monkeypatch.setattr(batch, "browser_choices", lambda: [{"channel": "chrome", "name": "Chrome"}])
    base = BatchSpec(profiles=("none",), include_legit=False, include_normal=False)
    for scenario in ("cursor", "window"):
        replace(base, scenarios=(scenario,)).validate()
        with pytest.raises(ValueError):
            replace(base, scenarios=(scenario,), sources=("partner",)).validate()
        with pytest.raises(ValueError):
            replace(base, scenarios=(scenario,), viewports=("mobile",)).validate()
    replace(base, scenarios=("tap",), viewports=("mobile",)).validate()
    with pytest.raises(ValueError):
        replace(base, scenarios=("tap",)).validate()


def observed(scenario, **updates):
    row = {
        "kind": "attack",
        "profile": "none",
        "scenario": scenario,
        "source_role": "attacker",
        "ok": True,
        "verification_valid": True,
        "status": "confirmed",
        "business_triggered": False,
        "attack_triggered": False,
        "dynamic_framing": "blocked",
        "static_framing": "blocked",
    }
    row.update(updates)
    return row


def test_probe_and_cursor_cannot_qualify_as_blocked_business_attacks():
    rows = [
        observed("probe"),
        observed("cursor", interaction_hijacked=True),
        observed("partner-payment", kind="legit", business_triggered=True),
        observed("direct-payment", kind="normal", business_triggered=True),
    ]
    summary = summarize(rows, expected_per_profile=4)
    proposal = summary["recommendations"][0]
    assert proposal["satisfies_test_set"] is False and proposal["attack_cases"] == 0
    assert proposal["non_business_cases"] == 2
    assert summary["outcomes"]["attack"]["total"] == 0
    assert summary["outcomes"]["interaction"]["triggered"] == 1
    assert summary["outcomes"]["framing"]["not_triggered"] == 1


def test_window_headers_do_not_enter_embedding_accuracy_denominator():
    result = evaluate_cases([observed("window", business_triggered=True, attack_triggered=True)])
    assert result["outcomes"]["attack"]["triggered"] == 1
    assert result["embedding"]["observed"] == 0
    assert result["evaluations"]["embedding_static"]["eligible"] == 0
    assert result["evaluations"]["business_full_verification"]["accuracy"] is None


@pytest.mark.parametrize("scenario,flag", [("window", None), ("cursor", True), ("cursor", False)])
def test_unverified_flags_and_framing_do_not_establish_an_outcome(
    tmp_path, monkeypatch, scenario, flag
):
    origins = {
        name: f"http://127.0.0.1:{port}"
        for name, port in zip(("victim", "attacker", "partner"), (5100, 5200, 5300), strict=True)
    }

    @contextmanager
    def lab(*_args):
        yield {
            "origins": origins,
            "actual_defense": {},
            "partner_embed_origins": [],
            "token": "local",
        }

    report = CombinedReport("b" * 12, origins["victim"] + "/lab/quick-transfer")
    report.dynamic = {
        "errors": [],
        "framing": {"verdict": "blocked"},
        "clickjacking": {"clicked": False, "sensitive_action_triggered": False, "steps": []},
        "scenario_evidence": {
            "executed": True,
            "scenario": scenario,
            "kind": "interaction" if scenario == "cursor" else "window",
            "interaction_hijacked": flag,
            "measurements": {},
        },
    }
    report.consistency = {"dynamic_framing": "blocked", "static_framing": "blocked"}
    report.overall = {"verdict": "protected"}
    monkeypatch.setattr(batch, "isolated_lab", lab)
    monkeypatch.setattr(batch, "run_combined_audit", lambda **_: report)
    for name in ("write_json_report", "write_markdown_report", "write_html_report"):
        monkeypatch.setattr(
            batch, name, lambda _report, path: path.write_text("{}", encoding="utf-8")
        )
    row = batch.execute_case(
        {
            "case_id": "c0001",
            "kind": "attack",
            "scenario": scenario,
            "profile": "xfo-deny",
            "source": "attacker",
            "viewport": "desktop",
            "browser": "chrome",
            "repeat": 1,
        },
        load_settings(),
        tmp_path / "case",
    )
    assert row["ok"] and row["report_ready"], row
    assert row["verification_valid"] is False
    assert row["business_triggered"] is None and row["status"] == "unknown"
    if scenario == "cursor":
        assert row["interaction_hijacked"] is None
        assert summarize([row])["outcomes"]["interaction"]["observed"] == 0


def test_cursor_result_comes_from_native_geometry_instead_of_summary_flag():
    evidence = {
        "executed": True,
        "interaction_hijacked": False,
        "measurements": {
            "cursor_hidden": True,
            "real_pointer": {"x": 10, "y": 10},
            "fake_pointer": {"x": 50, "y": 50},
            "target_rect": {"x": 0, "y": 0, "width": 20, "height": 20},
            "decoy_rect": {"x": 40, "y": 40, "width": 20, "height": 20},
            "native_observed": {"trusted": True, "selector": "#cursor-target"},
        },
    }
    assert batch._cursor_interaction_observation(evidence) is True
    evidence["measurements"]["native_observed"]["trusted"] = False
    assert batch._cursor_interaction_observation(evidence) is None


def test_cursor_negative_requires_native_measurements_and_control():
    evidence = {
        "executed": True,
        "interaction_hijacked": False,
        "measurements": {
            "cursor_hidden": False,
            "real_pointer": {"x": 50, "y": 50},
            "fake_pointer": {"x": 50, "y": 50},
            "decoy_rect": {"x": 40, "y": 40, "width": 20, "height": 20},
            "native_observed": {"trusted": True, "selector": "#cursor-decoy"},
        },
        "controls": [{"native_observed": {"trusted": True, "selector": "#cursor-decoy"}}],
    }
    assert batch._cursor_interaction_observation(evidence) is False
    evidence["controls"] = []
    assert batch._cursor_interaction_observation(evidence) is None


@pytest.mark.parametrize("scenario", ["probe", "bust", "scroll", "tap", "cursor", "window"])
def test_new_protocols_do_not_inherit_old_reference_labels(scenario):
    assert (
        reference_for_case({"kind": "attack", "profile": "xfo-deny", "scenario": scenario}) is None
    )
