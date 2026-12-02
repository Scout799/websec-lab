"""Real isolated browser acceptance of the workbench's four other profiles."""

import json
import time

import pytest
from playwright.sync_api import sync_playwright
from test_audit_console_e2e import CHROMIUM_CHANNELS
from test_audit_console_e2e import console_lab as console_lab

pytestmark = pytest.mark.skipif(not CHROMIUM_CHANNELS, reason="A system browser is required")


@pytest.mark.parametrize("selected", ["none", "xfo-deny", "confirm-reconfirm", "coop-same-origin"])
def test_profile_comparison_proves_observed_results_without_mutating_main_bank(
    console_lab, selected
):
    origins, artifacts = console_lab
    auditor = origins["auditor"]
    with sync_playwright() as playwright:
        request = playwright.request.new_context()
        try:
            before_profile = request.get(auditor + "/defense/state").json()
            before_business = request.get(auditor + "/audit/state?username=alice").json()
            assert before_business["account"]["balance_cents"] == 100_000
            assert before_business["transfers"] == []
            submitted = request.post(
                auditor + "/defense/verify",
                data={
                    "profile": selected,
                    "browser": CHROMIUM_CHANNELS[0],
                },
            )
            assert submitted.status == 202, submitted.text()
            job = submitted.json()
            total = 3 if selected == "none" else 6
            assert job["isolated"] is True and job["total"] == total
            assert job["scenario"] == ("window" if selected == "coop-same-origin" else "overlay")
            deadline = time.monotonic() + 240
            record = None
            while time.monotonic() < deadline:
                polled = request.get(auditor + job["status_url"])
                assert polled.ok, polled.text()
                record = polled.json()
                if record["status"] in {"done", "partial", "failed", "interrupted", "cancelled"}:
                    break
                time.sleep(0.3)
            assert record is not None
            # Preserve raw outcomes before assertions so a regression retains its evidence.
            saved = artifacts.parent / "profile-acceptance.json"
            saved.write_text(json.dumps(record, ensure_ascii=False, indent=2), encoding="utf-8")
            assert record["status"] == "done", record
            assert record["completed"] == record["total"] == total
            assert record["selected_profile"] == selected
            assert (
                request.get(auditor + "/defense/state").json()["profile"]
                == before_profile["profile"]
            )
            assert request.get(auditor + "/audit/state?username=alice").json() == before_business
            rows = {(row["profile"], row["kind"]): row for row in record["rows"]}
            expected_profiles = list(dict.fromkeys(("none", selected)))
            assert set(rows) == {
                (profile, kind)
                for profile in expected_profiles
                for kind in ("attack", "legit", "normal")
            }
            for (profile, kind), row in rows.items():
                blocked = profile == "xfo-deny" and kind in {"attack", "legit"}
                no_direct_transaction = (
                    profile in {"confirm-reconfirm", "coop-same-origin"} and kind == "attack"
                )
                triggered = not (blocked or no_direct_transaction)
                assert row["ok"] is True and row["report_ready"] is True, row
                assert row["errors"] == [] and row["verification_valid"] is True, row
                assert row["business_triggered"] is triggered, row
                assert row["actual_defense"]["name"] == profile
                assert row["origins"]["victim"] != origins["victim"]
                assert row["report_url"] and row["screenshots"], row
                report_response = request.get(
                    f"{auditor}/audit/experiments/{job['batch_id']}/case/{row['case_id']}/json"
                )
                assert report_response.ok, report_response.text()
                report = report_response.json()
                click = report["dynamic"]["clickjacking"]
                assert click["sensitive_action_triggered"] is triggered
                assert click["state_before"]["balance_cents"] == 100_000
                assert click["state_after"]["balance_cents"] == 100_000 - 123 * triggered
                delta = click["business_delta"]
                assert delta["attributed_changed"] is triggered
                assert len(delta["attributed_transfers"]) == int(triggered)
                public_delta = row["business_evidence"]["raw_states"]["business_delta"]
                assert public_delta["attributed_changed"] is triggered
                for shot in row["screenshots"]:
                    image = request.get(auditor + shot["url"])
                    assert image.ok and image.headers["content-type"].startswith("image/png")
                    assert image.body().startswith(b"\x89PNG\r\n\x1a\n")
                if blocked:
                    assert row["dynamic_framing"] == "blocked" and row["status"] == "blocked"
                if profile == "confirm-reconfirm" and kind == "attack":
                    assert row["dynamic_framing"] == "allowed"
                    assert row["status"] == "not_triggered"
                if profile == "coop-same-origin" and kind == "attack":
                    assert row["status"] == "not_triggered"
                    assert row["window_opener_isolated"] is True
                    scenario = row["scenario_evidence"]
                    observed = scenario["measurements"]
                    assert scenario["execution_scope"] == "controlled_browser_window_sequence"
                    assert observed["first_native_event"]["trusted"] is True
                    assert observed["decoy_closed"] is True
                    assert observed["target_handle_available"] is False
                    assert observed["second_click_performed"] is False
            # Explicitly retain the successful isolation check beside every full batch record.
            (artifacts.parent / "main-bank-unchanged.json").write_text(
                json.dumps(
                    {
                        "profile_before": before_profile["profile"],
                        "profile_after": before_profile["profile"],
                        "business_before": before_business,
                        "business_after": request.get(
                            auditor + "/audit/state?username=alice"
                        ).json(),
                    },
                    ensure_ascii=False,
                    indent=2,
                ),
                encoding="utf-8",
            )
        finally:
            request.dispose()
