"""Diagnoses must be supported by observations rather than selected defenses."""

import copy
from types import SimpleNamespace

import pytest
from jinja2 import Environment, FileSystemLoader, select_autoescape

from websec_lab.auditor.diagnosis import diagnose_report


@pytest.fixture
def verified_report():
    marker = "a" * 32
    transfer = {"id": 2, "recipient": "bob", "amount_cents": 123, "audit_run_id": marker}
    return {
        "target_url": f"http://127.0.0.1:5100/lab/quick-transfer?lab_run={marker}",
        "run_conditions": {"kind": "attack"},
        "dynamic": {
            "errors": [],
            "framing": {"verdict": "allowed", "blocked_by": []},
            "session_status": "logged_in",
            "clickjacking": {
                "clicked": True,
                "sensitive_action_triggered": True,
                "state_before": {"balance_cents": 100000, "transfers": [], "grants": []},
                "state_after": {"balance_cents": 99877, "transfers": [transfer], "grants": []},
                "business_delta": {
                    "attribution_basis": "audit_run_id",
                    "audit_run_id": marker,
                    "attributed_transfers": [transfer],
                    "attributed_grants": [],
                },
            },
        },
    }


def test_verified_business_uses_marked_new_record_and_accepts_objects(verified_report):
    diagnosis = diagnose_report(SimpleNamespace(as_dict=lambda: verified_report))
    assert diagnosis["cause"] == "business_triggered"
    assert diagnosis["confidence"] == "observed"
    assert diagnosis["evidence_refs"] == [
        "dynamic.clickjacking.business_delta.attributed_transfers[0]"
    ]
    assert diagnosis["stages"][-1]["status"] == "verified"


@pytest.mark.parametrize("kind", ["legit", "normal"])
def test_control_operation_is_not_called_an_attack(verified_report, kind):
    verified_report["run_conditions"]["kind"] = kind
    diagnosis = diagnose_report(verified_report)
    assert diagnosis["cause"] == "control_business_completed"
    assert "正常业务" in diagnosis["label"]


def test_boundary_operation_is_not_called_an_attack(verified_report):
    verified_report["run_conditions"]["source_role"] = "boundary"
    diagnosis = diagnose_report(verified_report)
    assert diagnosis["cause"] == "boundary_business_completed"
    assert diagnosis["kind"] == "boundary"
    assert "来源边界" in diagnosis["label"]


@pytest.mark.parametrize("change", ["wrong_marker", "old_record", "no_record", "wrong_target"])
def test_trigger_flag_cannot_replace_attributed_new_records(verified_report, change):
    click = verified_report["dynamic"]["clickjacking"]
    if change == "wrong_marker":
        click["business_delta"]["attributed_transfers"][0]["audit_run_id"] = "b" * 32
    elif change == "old_record":
        click["state_before"]["transfers"] = copy.deepcopy(click["state_after"]["transfers"])
    elif change == "no_record":
        click["business_delta"]["attributed_transfers"] = []
    else:
        verified_report["target_url"] = (
            "http://127.0.0.1:5100/lab/quick-transfer?lab_run=" + "b" * 32
        )
    diagnosis = diagnose_report(verified_report)
    assert diagnosis["cause"] == "unverified_business_claim"
    assert diagnosis["stages"][-1]["status"] != "verified"


def test_old_marker_record_without_snapshots_is_limited(verified_report):
    verified_report["dynamic"]["clickjacking"].pop("state_before")
    verified_report["dynamic"]["clickjacking"].pop("state_after")
    assert diagnose_report(verified_report)["confidence"] == "limited"


def test_legacy_window_is_labelled_with_weaker_attribution():
    diagnosis = diagnose_report(
        {
            "dynamic": {
                "clickjacking": {
                    "clicked": True,
                    "sensitive_action_triggered": True,
                    "business_delta": {"attribution_basis": "legacy_window", "changed": True},
                }
            }
        }
    )
    assert diagnosis["cause"] == "legacy_business_change"
    assert diagnosis["confidence"] == "limited"


def test_tool_failure_does_not_become_successful_blocking():
    diagnosis = diagnose_report(
        {"dynamic": {"errors": ["browser disconnected"], "framing": {"verdict": "blocked"}}}
    )
    assert diagnosis["cause"] == "execution_error"
    assert "异常" in diagnosis["label"]


@pytest.mark.parametrize(
    "kind,cause", [("attack", "frame_blocked"), ("legit", "control_frame_blocked")]
)
def test_frame_block_result_is_scoped_to_this_case(kind, cause):
    diagnosis = diagnose_report(
        {
            "run_conditions": {"kind": kind},
            "dynamic": {"framing": {"verdict": "blocked", "blocked_by": ["xfo"]}},
        }
    )
    assert diagnosis["cause"] == cause
    assert "本次" in diagnosis["scope"]
    assert "xfo" in diagnosis["explanations"][0]


def test_login_page_does_not_prove_cookie_block_reason():
    diagnosis = diagnose_report(
        {"dynamic": {"framing": {"verdict": "allowed"}, "session_status": "login_page_embedded"}}
    )
    assert diagnosis["cause"] == "embedded_session_missing"
    assert "尚需网络证据" in diagnosis["explanations"][0]
    assert "SameSite" not in diagnosis["label"]


@pytest.mark.parametrize(
    "observation,cause",
    [
        ({"url": "http://127.0.0.1:5100/lab/reauth"}, "reauthentication_required"),
        ({"url": "http://127.0.0.1:5100/lab/quick-transfer?stage=2"}, "confirmation_required"),
        ({"confirmation_required": True}, "confirmation_required"),
    ],
)
def test_confirmation_requires_actual_after_observation(observation, cause):
    report = {
        "dynamic": {
            "clickjacking": {"clicked": True, "steps": [{"after_observation": observation}]}
        }
    }
    assert diagnose_report(report)["cause"] == cause


def test_profile_name_and_alignment_failure_do_not_prove_cause():
    diagnosis = diagnose_report(
        {
            "run_conditions": {"defense_before": "confirm-reconfirm"},
            "dynamic": {"clickjacking": {"clicked": True, "steps": [{"aligned": False}]}},
        }
    )
    assert diagnosis["cause"] == "business_impact_unverified"


def test_completed_page_does_not_prove_confirmation_stopped_the_operation():
    report = {
        "dynamic": {
            "clickjacking": {
                "clicked": True,
                "steps": [
                    {
                        "after_observation": {
                            "url": "http://127.0.0.1:5100/lab/quick-transfer?stage=2",
                            "completed": True,
                        }
                    }
                ],
            }
        }
    }
    assert diagnose_report(report)["cause"] == "business_impact_unverified"


def test_actual_miss_is_explained():
    diagnosis = diagnose_report(
        {"dynamic": {"clickjacking": {"clicked": True, "steps": [{"hit_match": False}]}}}
    )
    assert diagnosis["cause"] == "click_missed_target"
    assert diagnosis["confidence"] == "observed"


def test_no_dynamic_data_is_unknown():
    diagnosis = diagnose_report({"static": {"risk": {"score": 100}}})
    assert diagnosis["cause"] == "no_dynamic_evidence"
    assert diagnosis["confidence"] == "unknown"


def test_diagnosis_partial_renders_and_escapes_user_fields(tmp_path):
    env = Environment(
        loader=FileSystemLoader("src/websec_lab/templates"), autoescape=select_autoescape(["html"])
    )
    diagnosis = diagnose_report({})
    diagnosis["explanations"] = ["<script>alert('bad')</script>"]
    html = env.get_template("auditor/diagnosis.html").render(diagnosis=diagnosis)
    assert 'id="diagnosis-evidence"' in html
    assert len(diagnosis["stages"]) == 5
    assert "&lt;script&gt;" in html and "<script>" not in html
