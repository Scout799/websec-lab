"""Public evidence stays grounded in saved state and actual browser responses."""

import base64
import json

import pytest

from websec_lab.auditor.evidence import build_evidence_view
from websec_lab.auditor.report import CombinedReport


@pytest.fixture
def saved_report(tmp_path):
    marker = "a" * 32
    transfer = {
        "id": 2,
        "recipient": "bob",
        "amount_cents": 123,
        "audit_run_id": marker,
        "created_at": "2026-11-26T14:28:26.273768",
    }
    report = CombinedReport(
        run_id="abcdef123456",
        target_url="http://127.0.0.1:5100/lab/quick-transfer?lab_run=" + marker,
        dynamic={
            "evidence_dir": str(tmp_path),
            "clickjacking": {
                "state_before": {"balance_cents": 99877, "transfers": [{"id": 1}], "grants": []},
                "state_after": {
                    "balance_cents": 99754,
                    "transfers": [{"id": 1}, transfer],
                    "grants": [],
                },
                "business_delta": {
                    "balance_delta_cents": -123,
                    "attribution_basis": "audit_run_id",
                    "audit_run_id": marker,
                    "attributed_transfers": [transfer],
                    "attributed_grants": [],
                    "unrelated_transfers": [],
                    "unrelated_grants": [],
                },
            },
        },
    )
    network = {
        "entries": [
            {"method": "POST", "url": "http://127.0.0.1:5100/login", "status": 302},
            {"method": "GET", "url": report.target_url, "status": 200},
            {"method": "POST", "url": "http://example.test:5100/lab/quick-transfer", "status": 200},
            {
                "method": "POST",
                "url": "http://127.0.0.1:5100/lab/quick-transfer?recipient=bob&amount_cents=123",
                "status": 200,
                "resource_type": "document",
                "timestamp": 1795703306.2981567,
            },
        ]
    }
    documents = {
        "documents": [
            {"url": report.target_url, "phase": "hijack_points", "status": 200},
            {
                "url": report.target_url,
                "phase": "framing",
                "status": 200,
                "timestamp": 1795703305.8048775,
                "headers": {"content-type": ["text/html"]},
            },
            {"url": "http://127.0.0.1:5100/login", "phase": "login", "status": 200},
        ]
    }
    (tmp_path / "network_log.json").write_text(json.dumps(network), encoding="utf-8")
    (tmp_path / "key_documents.json").write_text(json.dumps(documents), encoding="utf-8")
    return report


def download_payload(view):
    prefix, encoded = view["download_uri"].split(",", 1)
    assert prefix == "data:application/json;base64"
    return json.loads(base64.b64decode(encoded))


def test_actual_business_and_post_are_exposed_together(saved_report):
    view = build_evidence_view(saved_report)
    business = view["business"]
    assert business["before_balance"] == "998.77"
    assert business["after_balance"] == "997.54"
    assert business["delta_balance"] == "-1.23"
    assert (business["before_transfer_count"], business["after_transfer_count"]) == (1, 2)
    assert business["before_grant_count"] == business["after_grant_count"] == 0
    assert business["attributed_transfers"][0]["id"] == 2
    assert business["marker"] == business["attributed_transfers"][0]["audit_run_id"]
    assert len(view["requests"]) == 1
    assert view["requests"][0]["timestamp"] == "2026-11-26 14:28:26.298 UTC"
    assert view["requests"][0]["method"] == "POST"
    assert view["requests"][0]["status"] == 200
    assert len(view["documents"]) == 1
    assert view["documents"][0]["phase"] == "framing"
    assert view["missing"] == []
    payload = download_payload(view)
    assert payload["report_id"] == saved_report.run_id
    assert set(payload["source_files"]) == {"report.json", "network_log.json", "key_documents.json"}
    assert payload["business"]["raw_states"]["state_before"]["balance_cents"] == 99877


def test_missing_data_does_not_become_zero_or_success():
    view = build_evidence_view(CombinedReport("abcdef123456", "http://localhost/x"))
    business = view["business"]
    assert business["before_balance"] == business["after_balance"] == "未采集"
    assert business["delta_balance"] == "未采集"
    assert business["before_transfer_count"] is None
    assert business["unrelated_grant_count"] is None
    assert business["raw_states"]["state_before"] is None
    assert business["basis"] == "unconfirmed"
    assert view["requests"] == view["documents"] == view["available_evidence"] == []
    assert len(view["missing"]) == 4


def test_zero_balances_and_empty_records_are_real_observations(saved_report):
    click = saved_report.dynamic["clickjacking"]
    click["state_before"] = click["state_after"] = {
        "balance_cents": 0,
        "transfers": [],
        "grants": [],
    }
    click["business_delta"]["balance_delta_cents"] = 0
    business = build_evidence_view(saved_report)["business"]
    assert (
        business["before_balance"]
        == business["after_balance"]
        == business["delta_balance"]
        == "0.00"
    )
    assert business["before_transfer_count"] == business["after_grant_count"] == 0


@pytest.mark.parametrize("contents", ["invalid-json", '{"entries": {}}'])
def test_corrupt_network_log_keeps_business_evidence(saved_report, tmp_path, contents):
    (tmp_path / "network_log.json").write_text(contents, encoding="utf-8")
    view = build_evidence_view(saved_report)
    assert view["requests"] == []
    assert view["business"]["attributed_transfers"][0]["id"] == 2
    assert any("network_log.json" in message for message in view["missing"])
    assert "network_log.json" not in download_payload(view)["source_files"]


def test_download_redacts_headers_and_url_credentials(saved_report, tmp_path):
    target = (
        "http://user:pass@127.0.0.1:5100/lab/quick-transfer?token=TOKEN&lab_run=aaa#password=FRAG"
    )
    saved_report.target_url = target
    headers = {
        "Set-Cookie": ["session=COOKIE"],
        "Authorization": ["Bearer AUTH"],
        "x-websec-test-token": "HEADER_TOKEN",
        "Content-Type": ["text/html"],
        "nested": {"password": "PASS", "cookie": "OTHER_COOKIE"},
    }
    (tmp_path / "key_documents.json").write_text(
        json.dumps(
            {"documents": [{"url": target, "phase": "click", "headers": headers, "status": 200}]}
        ),
        encoding="utf-8",
    )
    saved_report.dynamic["clickjacking"]["state_after"]["password"] = "STATE_PASSWORD"
    saved_report.dynamic["clickjacking"]["state_after"]["storage_state"] = {
        "cookies": ["STATE_COOKIE"]
    }
    view = build_evidence_view(saved_report)
    encoded_payload = json.dumps(download_payload(view))
    for secret in (
        "TOKEN",
        "AUTH",
        "HEADER_TOKEN",
        "COOKIE",
        "OTHER_COOKIE",
        "STATE_PASSWORD",
        "STATE_COOKIE",
        "FRAG",
    ):
        assert secret not in encoded_payload
    assert "user:pass" not in encoded_payload
    assert view["documents"][0]["headers"]["Set-Cookie"] == "[redacted]"
    assert view["documents"][0]["headers"]["Content-Type"] == ["text/html"]


def test_multistep_includes_grant_only_when_it_was_requested(saved_report, tmp_path):
    path = tmp_path / "network_log.json"
    payload = json.loads(path.read_text(encoding="utf-8"))
    payload["entries"].append(
        {"method": "POST", "url": "http://127.0.0.1:5100/lab/quick-grant", "status": 200}
    )
    path.write_text(json.dumps(payload), encoding="utf-8")
    assert len(build_evidence_view(saved_report)["requests"]) == 1
    saved_report.dynamic["clickjacking"]["note"] = "scenario=multistep; steps=2"
    assert len(build_evidence_view(saved_report)["requests"]) == 2


def test_log_paths_only_use_declared_run_and_known_names(saved_report, tmp_path):
    secret = tmp_path / "storage_state.json"
    secret.write_text(
        '{"entries":[{"method":"POST","url":"http://127.0.0.1:5100/lab/quick-transfer","status":999}]}',
        encoding="utf-8",
    )
    saved_report.evidence["network_log.json"] = str(secret)
    view = build_evidence_view(saved_report)
    assert view["requests"][0]["status"] == 200
    assert "storage_state.json" not in json.dumps(download_payload(view))


def test_explicit_log_mapping_supports_old_reports_without_directory(saved_report, tmp_path):
    saved_report.dynamic.pop("evidence_dir")
    saved_report.evidence = {
        name: str(tmp_path / name) for name in ("network_log.json", "key_documents.json")
    }
    view = build_evidence_view(saved_report.as_dict())
    assert len(view["requests"]) == len(view["documents"]) == 1
    assert view["missing"] == []


def test_no_timestamp_or_invalid_balances_are_not_fabricated(saved_report, tmp_path):
    saved_report.dynamic["clickjacking"]["state_before"]["balance_cents"] = True
    saved_report.dynamic["clickjacking"]["state_after"] = {}
    path = tmp_path / "network_log.json"
    network = json.loads(path.read_text(encoding="utf-8"))
    network["entries"][-1].pop("timestamp")
    path.write_text(json.dumps(network), encoding="utf-8")
    view = build_evidence_view(saved_report)
    assert view["requests"][0]["timestamp"] == "未采集"
    assert view["business"]["before_balance"] == "未采集"
    assert view["business"]["after_balance"] == "未采集"
    assert view["business"]["raw_states"]["state_after"] is None
    assert any("点击后业务快照" in message for message in view["missing"])
