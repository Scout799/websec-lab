"""Real batch adapters preserve each scenario's actual observation scope."""

import json
from dataclasses import replace

import pytest

from websec_lab.auditor.batch import browser_choices, execute_case, summarize
from websec_lab.config import load_settings

CHANNEL = next(
    (item["channel"] for item in browser_choices() if item["channel"] in {"chrome", "msedge"}), None
)
pytestmark = pytest.mark.skipif(CHANNEL is None, reason="A local Chromium browser is required")


@pytest.mark.parametrize(
    "scenario,profile",
    [
        ("probe", "none"),
        ("cursor", "none"),
        ("window", "none"),
        ("window", "xfo-deny"),
        ("window", "coop-same-origin"),
    ],
)
def test_real_scoped_batch_outcomes(tmp_path, scenario, profile):
    settings = replace(
        load_settings(),
        artifact_dir=tmp_path / "artifacts",
        log_dir=tmp_path / "logs",
        database_path=tmp_path / "unused.sqlite3",
    )
    case = {
        "case_id": "c0001",
        "kind": "attack",
        "profile": profile,
        "scenario": scenario,
        "source": "attacker",
        "browser": CHANNEL,
        "viewport": "desktop",
        "repeat": 1,
    }
    directory = tmp_path / "case"
    row = execute_case(case, settings, directory)
    assert row["ok"] is True and row["report_ready"] is True, row
    assert row["verification_valid"] is True, row
    payload = json.loads((directory / "report/report.json").read_text(encoding="utf-8"))
    assert payload["run_conditions"]["scenario"] == scenario
    assert row.get("reference") is None
    summary = summarize([row], expected_per_profile=1)
    assert summary["recommendations"][0]["satisfies_test_set"] is False
    if scenario == "probe":
        assert row["assessment_scope"] == "framing" and row["status"] == "framing_allowed"
        assert row["business_triggered"] is None
        assert summary["outcomes"]["attack"]["total"] == 0
    elif scenario == "cursor":
        assert row["assessment_scope"] == "interaction" and row["interaction_hijacked"] is True
        assert row["business_triggered"] is None
        assert summary["outcomes"]["interaction"]["triggered"] == 1
        assert summary["outcomes"]["attack"]["total"] == 0
    elif profile == "coop-same-origin":
        assert row["window_opener_isolated"] is True
        assert row["business_triggered"] is False and row["status"] == "not_triggered"
    else:
        assert row["business_triggered"] is True and row["status"] == "confirmed"
        assert summary["outcomes"]["attack"]["triggered"] == 1
        assert summary["embedding"]["observed"] == 0
    assert not settings.database_path.exists()
