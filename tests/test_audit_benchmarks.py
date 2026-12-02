"""Versioned experiment labels remain separate from detector outputs."""

from dataclasses import replace
from types import SimpleNamespace

import pytest

from websec_lab.auditor import benchmarks
from websec_lab.auditor.benchmarks import reference_for_case
from websec_lab.auditor.evaluation import evaluate_cases
from websec_lab.defense import load_defense_settings


@pytest.mark.parametrize(
    "profile,source,embedding,business",
    [
        ("none", "attacker", True, True),
        ("xfo-deny", "attacker", False, False),
        ("xfo-sameorigin", "same-origin", True, True),
        ("csp-partner-allowlist", "partner", True, True),
        ("csp-partner-allowlist", "attacker", False, False),
        ("confirm-reconfirm", "attacker", True, False),
    ],
)
def test_predeclared_embedding_and_operation_labels(profile, source, embedding, business):
    label = reference_for_case(
        {"kind": "attack", "scenario": "overlay", "profile": profile, "source": source}
    )
    assert label["expected_embedding"] is embedding
    assert label["expected_business"] is business
    assert label["source"] == "curated_local_lab_v1"


def test_normal_confirmation_and_legit_deny_are_distinct():
    normal = reference_for_case({"kind": "normal", "profile": "confirm-reconfirm"})
    legal = reference_for_case({"kind": "legit", "profile": "xfo-deny"})
    assert normal["expected_embedding"] is None and normal["expected_business"] is True
    assert legal["expected_embedding"] is False and legal["expected_business"] is False


def test_modified_policy_is_not_silently_given_old_labels(monkeypatch):
    changed = replace(load_defense_settings().profile("xfo-deny"), xfo=None)
    monkeypatch.setattr(
        benchmarks, "load_defense_settings", lambda: SimpleNamespace(profile=lambda _: changed)
    )
    assert (
        reference_for_case({"kind": "attack", "scenario": "overlay", "profile": "xfo-deny"}) is None
    )


def test_embedding_and_business_evaluation_use_different_labels():
    case = {"kind": "attack", "profile": "confirm-reconfirm", "scenario": "overlay"}
    case.update(
        reference=reference_for_case(case),
        ok=True,
        static_framing="allowed",
        dynamic_framing="allowed",
        session_status="logged_in",
        attack_triggered=False,
    )
    evaluation = evaluate_cases([case])["evaluations"]
    assert evaluation["embedding_static"]["confusion"]["tp"] == 1
    assert evaluation["business_headers_only"]["confusion"]["fp"] == 1
    assert evaluation["business_full_verification"]["confusion"]["tn"] == 1
