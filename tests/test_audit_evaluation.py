"""Evaluation keeps experiment observations separate from reference labels."""

import json

import pytest

from websec_lab.auditor.evaluation import evaluate_cases, wilson_interval


def case(**updates):
    row = {
        "kind": "attack",
        "ok": True,
        "status": "confirmed",
        "profile": "none",
        "scenario": "overlay",
        "browser": "chrome",
        "viewport": "desktop",
        "static_framing": "allowed",
        "dynamic_framing": "allowed",
        "session_status": "logged_in",
        "attack_triggered": True,
        "duration_s": 2,
        "repeat": 1,
    }
    row.update(updates)
    return row


def test_without_independent_labels_reports_only_observed_rates():
    result = evaluate_cases([case()])
    assert result["outcomes"]["attack"]["rate"] == 1
    evaluation = result["evaluations"]["business_full_verification"]
    assert evaluation["accuracy"] is None and evaluation["independent"] is False
    assert sum(evaluation["confusion"].values()) == 0
    same_run = result["observed_comparisons"]["business_full_verification"]
    assert same_run["agreement_rate"] == 1 and same_run["independent"] is False
    assert "accuracy" not in same_run


def test_unknown_errors_and_cancelled_cases_keep_separate_denominators():
    result = evaluate_cases(
        [
            case(),
            case(attack_triggered=False, repeat=2),
            case(attack_triggered=None, repeat=3),
            case(ok=False, status="error", errors=["browser closed"], repeat=4),
            case(status="cancelled", repeat=5),
        ]
    )
    outcomes = result["outcomes"]["attack"]
    assert outcomes["total"] == 5 and outcomes["observed"] == 2
    assert outcomes["triggered"] == outcomes["not_triggered"] == outcomes["unknown"] == 1
    assert outcomes["failed"] == outcomes["pending_or_cancelled"] == 1
    assert outcomes["rate"] == 0.5 and outcomes["coverage"] == 0.4
    assert result["totals"]["completed"] == 3


def test_control_operations_are_independent_of_attack_results():
    result = evaluate_cases(
        [
            case(kind="legit", attack_triggered=None, legitimate_business_triggered=True),
            case(kind="normal", attack_triggered=None, business_triggered=False),
            case(kind="normal", attack_triggered=None, normal_business_triggered=True),
        ]
    )
    assert result["outcomes"]["legit"]["rate"] == 1
    assert result["outcomes"]["normal"]["rate"] == 0.5
    assert result["outcomes"]["attack"]["observed"] == 0
    assert result["evaluations"]["business_headers_only"]["eligible"] == 0


def test_boundary_sources_are_not_attacker_success_or_accuracy_samples():
    result = evaluate_cases(
        [
            case(source_role="attacker", attack_triggered=False),
            case(
                source_role="boundary", attack_triggered=True, actual_origin="http://127.0.0.1:5300"
            ),
        ]
    )
    assert result["totals"]["attack"] == result["totals"]["boundary"] == 1
    assert result["outcomes"]["attack"]["rate"] == 0
    assert result["outcomes"]["boundary"]["rate"] == 1
    assert result["evaluations"]["business_headers_only"]["eligible"] == 1


def test_reference_labels_measure_each_layer_separately():
    reference = {
        "independent": True,
        "source": "manually_verified_fixture_v1",
        "expected_embedding": "allowed",
        "expected_business": False,
    }
    result = evaluate_cases([case(attack_triggered=False, reference=reference)])
    assert result["evaluations"]["embedding_static"]["confusion"]["tp"] == 1
    assert result["evaluations"]["business_headers_only"]["confusion"]["fp"] == 1
    assert result["evaluations"]["business_embed_session"]["confusion"]["fp"] == 1
    assert result["evaluations"]["business_full_verification"]["confusion"]["tn"] == 1


def test_confusion_matrix_and_unknown_predictions_are_correct():
    def labelled(expected, **updates):
        return case(
            reference={
                "independent": True,
                "source": "reference_suite",
                "expected_business": expected,
            },
            **updates,
        )

    rows = [
        labelled(True),
        labelled(False),
        labelled(False, static_framing="blocked"),
        labelled(True, static_framing="blocked"),
        labelled(False, static_framing=None),
        labelled(False, ok=False, errors=["timeout"]),
    ]
    metric = evaluate_cases(rows)["evaluations"]["business_headers_only"]
    assert metric["confusion"] == {"tp": 1, "fp": 1, "tn": 1, "fn": 1}
    assert metric["evaluated"] == 4 and metric["labelled"] == 5
    assert metric["unknown_prediction"] == metric["excluded_errors"] == 1
    assert metric["precision"] == metric["recall"] == metric["fpr"] == metric["accuracy"] == 0.5
    assert metric["coverage"] == 0.8


@pytest.mark.parametrize(
    "source,independent", [("self", True), ("same_audit", True), ("fixture", False), ("", True)]
)
def test_self_or_unverified_reference_is_not_reported_as_independent(source, independent):
    result = evaluate_cases(
        [case(reference={"expected_business": True, "source": source, "independent": independent})]
    )
    metric = result["evaluations"]["business_full_verification"]
    assert metric["accuracy"] is None and metric["missing_reference"] == 1


def test_embedding_session_baseline_preserves_unknown_state():
    rows = [case(session_status="unconfirmed"), case(session_status="login_page_embedded")]
    for row in rows:
        row["reference"] = {"expected_business": False, "source": "fixture", "independent": True}
    metric = evaluate_cases(rows)["evaluations"]["business_embed_session"]
    assert metric["unknown_prediction"] == 1 and metric["confusion"]["tn"] == 1


def test_wilson_intervals_do_not_turn_three_successes_into_certainty():
    interval = wilson_interval(3, 3)
    assert 0.4 < interval["low"] < 0.5 and interval["high"] == 1
    assert wilson_interval(0, 0)["low"] is None
    with pytest.raises(ValueError):
        wilson_interval(4, 3)


def test_repetition_groups_capture_mixed_outcomes_and_timing():
    result = evaluate_cases(
        [
            case(repeat=1, duration_s=1),
            case(repeat=2, duration_s=3, attack_triggered=False),
            case(repeat=3, duration_s=2),
        ]
    )
    repetition = result["repetitions"][0]
    assert repetition["distinct_repeats"] == 3 and repetition["mixed_outcomes"] is True
    assert result["timing"] == {
        "observed": 3,
        "total_seconds": 6,
        "mean_seconds": 2,
        "median_seconds": 2,
        "p95_seconds": 3,
    }
    assert result["groups"]["browser"][0]["value"] == "chrome"
    assert result["groups"]["browser"][0]["outcomes"]["attack"]["observed"] == 3


def test_bad_observations_and_nonfinite_durations_remain_json_safe():
    result = evaluate_cases(
        [
            case(dynamic_framing={}, attack_triggered="true", duration_s=float("nan")),
            case(duration_s=-1, attack_triggered=None),
        ]
    )
    assert result["outcomes"]["attack"]["rate"] is None
    assert result["timing"]["observed"] == 0
    json.dumps(result, allow_nan=False)


def test_empty_suite_has_unknown_rates():
    result = evaluate_cases([])
    assert result["totals"]["cases"] == 0
    assert result["outcomes"]["attack"]["rate"] is None
    assert result["embedding"]["block_rate"] is None
