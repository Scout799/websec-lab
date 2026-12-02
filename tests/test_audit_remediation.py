"""Defense exports require a complete, supported experiment result."""

from copy import deepcopy

import yaml

from websec_lab.auditor.remediation import build_defense_plan
from websec_lab.config import load_settings
from websec_lab.defense import expand_partner_origins, load_defense_settings


def record():
    profile = load_defense_settings().profile("csp-partner-allowlist")
    partner = load_settings().service("partner")
    origins = [partner.public_origin, f"http://localhost:{partner.port}"]
    return {
        "batch_id": "abcdef123456",
        "status": "done",
        "completed": 3,
        "total": 3,
        "spec": {"profiles": ["csp-partner-allowlist"], "browsers": ["chrome"]},
        "rows": [
            {
                "case_id": f"c{index:04d}",
                "profile": "csp-partner-allowlist",
                "profile_definition": profile.as_dict(),
                "actual_defense": expand_partner_origins(profile, origins).as_dict(),
                "partner_embed_origins": origins,
            }
            for index in range(1, 4)
        ],
        "summary": {
            "recommendations": [
                {
                    "profile": "csp-partner-allowlist",
                    "satisfies_test_set": True,
                    "fully_observed": True,
                    "complete": True,
                }
            ]
        },
    }


def test_export_is_valid_defense_configuration_with_current_partner_origins(tmp_path):
    settings = load_settings()
    plan = build_defense_plan(record(), settings)
    assert plan["eligible_profiles"] == ["csp-partner-allowlist"]
    proposal = plan["proposals"][0]
    assert proposal["case_ids"] == ["c0001", "c0002", "c0003"]
    assert (
        settings.service("partner").public_origin
        in proposal["headers"]["Content-Security-Policy"][0]
    )
    path = tmp_path / "candidate.yaml"
    path.write_text(proposal["yaml"], encoding="utf-8")
    loaded = load_defense_settings(path)
    assert loaded.default_profile == "csp-partner-allowlist"
    assert "partner" not in loaded.profile(None).csp_frame_ancestors
    assert yaml.safe_load(proposal["yaml"])["profiles"]


def test_incomplete_or_unobserved_results_never_become_recommended():
    baseline = record()
    for status in ("queued", "running", "cancelled", "interrupted", "failed"):
        candidate = deepcopy(baseline)
        candidate["status"] = status
        assert build_defense_plan(candidate, load_settings())["eligible_profiles"] == []
    candidate = deepcopy(baseline)
    candidate["summary"]["recommendations"][0]["fully_observed"] = False
    assert build_defense_plan(candidate, load_settings())["eligible_profiles"] == []


def test_plan_does_not_modify_record_and_unknown_profiles_are_ignored():
    source = record()
    source["summary"]["recommendations"].append({"profile": "not-a-real-profile"})
    original = deepcopy(source)
    plan = build_defense_plan(source, load_settings())
    assert source == original
    assert len(plan["proposals"]) == 1


def test_old_or_changed_profile_cannot_reuse_a_previous_recommendation():
    source = record()
    source["rows"][0].pop("profile_definition")
    assert build_defense_plan(source, load_settings())["eligible_profiles"] == []
    source = record()
    source["rows"][0]["profile_definition"]["xfo"] = "DENY"
    plan = build_defense_plan(source, load_settings())
    assert plan["eligible_profiles"] == []
    assert plan["proposals"][0]["configuration_matches_tests"] is False
