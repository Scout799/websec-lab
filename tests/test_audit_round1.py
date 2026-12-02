"""Round-1 regressions: run conditions, unified config, three-result split,
record-level business attribution, and probe-origin alignment."""

from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from flask.testing import FlaskClient

from websec_lab.auditor import create_app as create_auditor_app
from websec_lab.auditor.dynamic.models import (
    BusinessDelta,
    ClickjackingResult,
    DynamicAuditResult,
    FrameCheckResult,
)
from websec_lab.auditor.dynamic.runner import _business_delta
from websec_lab.config import load_settings

# ---- R1-2: unified config --------------------------------------------------


def test_factory_stores_settings_snapshot(tmp_path) -> None:  # type: ignore[no-untyped-def]
    settings = replace(load_settings())
    app = create_auditor_app(settings=settings)
    assert app.config["LAB_SETTINGS"] is settings


def test_console_uses_factory_settings_for_defaults(tmp_path) -> None:  # type: ignore[no-untyped-def]
    """The known-bug regression: custom victim port must reach the defaults."""

    settings = replace(load_settings())
    services = dict(settings.services)
    services["victim"] = replace(
        services["victim"], port=15100, public_origin="http://127.0.0.1:15100"
    )
    services["attacker"] = replace(
        services["attacker"], port=15200, public_origin="http://127.0.0.1:15200"
    )
    patched = replace(
        settings,
        services=services,
        artifact_dir=tmp_path / "artifacts",
        log_dir=tmp_path / "logs",
        database_path=tmp_path / "victim.sqlite3",
    )
    app = create_auditor_app(settings=patched, test_config={"TESTING": True})
    client = app.test_client()
    with client:
        page = client.get("/audit")
        body = page.get_data(as_text=True)

    assert "http://127.0.0.1:15100/lab/quick-transfer" in body  # target default
    assert "http://127.0.0.1:15200" in body  # ancestor default
    assert ":5100" not in body  # the old hardcoded default must be gone


def test_console_token_prefers_app_config(monkeypatch: pytest.MonkeyPatch) -> None:
    app = create_auditor_app(test_config={"TESTING": True, "TEST_API_TOKEN": "custom-token"})
    with app.test_request_context("/audit"):
        from websec_lab.auditor.audit_console import _test_token

        assert _test_token() == "custom-token"


def test_inputs_validated_before_defense_swap(attacker_free_client: FlaskClient) -> None:
    """Invalid input must 400 WITHOUT calling the defense-swap endpoint."""

    response = attacker_free_client.post(
        "/audit",
        data={
            "target": "https://evil.example.com/x",
            "ancestor": "http://127.0.0.1:5200",
            "username": "alice",
            "password": "alice-lab",
            "click": "on",
            "defense": "xfo-deny",
        },
    )
    assert response.status_code == 400
    assert "本地目标" in response.get_data(as_text=True)


@pytest.fixture
def attacker_free_client(monkeypatch: pytest.MonkeyPatch) -> FlaskClient:
    """Console client where defense-swap/network are intercepted."""

    app = create_auditor_app(test_config={"TESTING": True})
    monkeypatch.setattr(
        "websec_lab.auditor.audit_console._apply_defense",
        lambda name: pytest.fail("defense must not run for invalid input"),
    )
    return app.test_client()


def test_unknown_account_rejected(attacker_free_client: FlaskClient) -> None:
    response = attacker_free_client.post(
        "/audit",
        data={
            "target": "http://127.0.0.1:5100/lab/quick-transfer",
            "ancestor": "http://127.0.0.1:5200",
            "username": "root",
            "password": "x",
            "click": "on",
            "defense": "keep",
        },
    )
    assert response.status_code == 400
    assert "测试账户" in response.get_data(as_text=True)


def test_live_state_follows_known_user_only() -> None:
    app = create_auditor_app(test_config={"TESTING": True})
    client = app.test_client()
    assert client.get("/audit/state?username=bob").status_code in (200, 502)
    assert client.get("/audit/state?username=admin").status_code == 400


# ---- R1-4: record-level attribution ----------------------------------------


def test_business_delta_attributes_only_new_records() -> None:
    before = {
        "balance_cents": 100_000,
        "transfers": [{"id": 1, "recipient": "bob", "amount_cents": 123, "note": "旧记录"}],
        "grants": [{"id": 1, "client_name": "Old", "scope": "profile:read"}],
    }
    after = {
        "balance_cents": 99_877,
        "transfers": [
            {"id": 1, "recipient": "bob", "amount_cents": 123, "note": "旧记录"},
            {"id": 2, "recipient": "bob", "amount_cents": 123, "note": "快捷转账实验"},
        ],
        "grants": [
            {"id": 1, "client_name": "Old", "scope": "profile:read"},
            {"id": 2, "client_name": "Lab Partner Demo", "scope": "profile:read"},
        ],
    }

    delta = _business_delta(before, after)

    assert delta.changed is True
    assert delta.balance_delta_cents == -123
    assert [item["id"] for item in delta.new_transfers] == [2]
    assert [item["id"] for item in delta.new_grants] == [2]
    assert delta.removed_grant_ids == []
    assert "新增转账 1 笔" in delta.note


def test_business_delta_without_change() -> None:
    snapshot = {
        "balance_cents": 100_000,
        "transfers": [{"id": 1, "recipient": "bob", "amount_cents": 123, "note": ""}],
        "grants": [],
    }
    delta = _business_delta(snapshot, snapshot)
    assert delta.changed is False
    assert delta.new_transfers == []
    assert "未观察到业务记录变化" in delta.note


def test_business_delta_missing_snapshot() -> None:
    delta = _business_delta(None, {"balance_cents": 1, "transfers": [], "grants": []})
    assert delta.changed is None
    assert "无法归因" in delta.note


# ---- R1-3: session status + serialized summary ------------------------------


def test_session_status_values_serialize() -> None:
    result = DynamicAuditResult(run_id="x", target_url="http://victim.test/x")
    result.session_status = "login_page_embedded"
    result.session_evidence = {"loaded_frame_url": "http://victim.test/login"}
    payload = result.as_dict()

    assert payload["session_status"] == "login_page_embedded"
    assert payload["session_evidence"]["loaded_frame_url"] == "http://victim.test/login"
    assert payload["summary"]["session_status"] == "login_page_embedded"


def test_requested_vs_actual_probe_origin_fields() -> None:
    result = DynamicAuditResult(run_id="x", target_url="http://victim.test/x")
    result.requested_probe_origin = "http://partner.test:5300"
    result.probe_origin = "http://partner.test:5300"
    result.probe_origin_match = True
    result.probe_unavailable_reason = None

    payload = result.as_dict()

    assert payload["requested_probe_origin"] == "http://partner.test:5300"
    assert payload["probe_origin_match"] is True
    assert payload["probe_unavailable_reason"] is None


def test_defense_change_detection_fields() -> None:
    result = DynamicAuditResult(run_id="x", target_url="http://victim.test/x")
    result.defense_before = "none"
    result.defense_after = "xfo-deny"
    result.defense_changed_during_run = True

    payload = result.as_dict()

    assert payload["defense_before"] == "none"
    assert payload["defense_after"] == "xfo-deny"
    assert payload["defense_changed_during_run"] is True


# ---- R1-1: probe origin availability ----------------------------------------


def test_probe_origin_available_checks_entry() -> None:
    from websec_lab.auditor.dynamic.runner import _probe_origin_available

    def fake_get(url, **kwargs):  # type: ignore[no-untyped-def]
        assert "/probe/embed" in url
        return SimpleNamespace(status_code=200)

    with patch("websec_lab.auditor.dynamic.runner.local_get", fake_get):
        ok, reason = _probe_origin_available("http://127.0.0.1:5400")
    assert ok is True and reason is None


def test_probe_origin_unavailable_reports_reason() -> None:
    from websec_lab.auditor.dynamic.runner import _probe_origin_available

    def fake_get(url, **kwargs):  # type: ignore[no-untyped-def]
        return SimpleNamespace(status_code=404)

    with patch("websec_lab.auditor.dynamic.runner.local_get", fake_get):
        ok, reason = _probe_origin_available("http://127.0.0.1:5300")
    assert ok is False
    assert "HTTP 404" in reason


# ---- report-level: run conditions + three results ---------------------------


def _report_with_conditions() -> DynamicAuditResult:
    result = DynamicAuditResult(run_id="r1", target_url="http://127.0.0.1:5100/lab/quick-transfer")
    result.requested_probe_origin = "http://127.0.0.1:5200"
    result.probe_origin = "http://127.0.0.1:5200"
    result.probe_origin_match = True
    result.session_status = "logged_in"
    result.defense_before = "none"
    result.defense_after = "none"
    result.final_url = "http://127.0.0.1:5100/lab/quick-transfer"
    result.final_url_stage = "framing_probe"
    result.browser = {"name": "Chrome", "engine": "chromium", "version": "155"}
    result.framing = FrameCheckResult(
        ancestor="http://127.0.0.1:5200", verdict="allowed", blocked_by=[]
    )
    result.clickjacking = ClickjackingResult(
        clicked=True,
        iframe_reloaded=True,
        sensitive_action_triggered=True,
        business_delta=BusinessDelta(
            balance_delta_cents=-123,
            new_transfers=[
                {"id": 2, "recipient": "bob", "amount_cents": 123, "note": "快捷转账实验"}
            ],
            changed=True,
            note="新增转账 1 笔；余额变化 -123 分",
        ),
    )
    return result


def test_markdown_report_contains_conditions_and_three_results(tmp_path) -> None:  # type: ignore[no-untyped-def]
    from websec_lab.auditor.report import write_markdown_report

    report = _build_report_from_dynamic(_report_with_conditions())
    path = write_markdown_report(report, tmp_path / "report.md")
    text = path.read_text(encoding="utf-8")

    assert "本次运行条件" in text
    assert "请求嵌入来源" in text
    assert "实际测试来源" in text
    assert "来源一致" in text
    assert "三类结果" in text
    assert "已登录" in text
    assert "触发" in text
    assert "新增转账：记录 #2" in text
    assert "余额变化：-123 分" in text


def test_json_report_carries_run_conditions(tmp_path) -> None:  # type: ignore[no-untyped-def]
    import json

    from websec_lab.auditor.report import write_json_report

    report = _build_report_from_dynamic(_report_with_conditions())
    path = write_json_report(report, tmp_path / "report.json")
    payload = json.loads(path.read_text(encoding="utf-8"))

    conditions = payload["run_conditions"]
    assert conditions["requested_ancestor"] == "http://127.0.0.1:5200"
    assert conditions["actual_probe_origin"] == "http://127.0.0.1:5200"
    assert conditions["source_matches_request"] is True
    assert conditions["account"] == "alice"
    assert conditions["defense_before"] == "none"
    assert payload["overall"]["session_status"] == "logged_in"
    delta = payload["dynamic"]["clickjacking"]["business_delta"]
    assert delta["balance_delta_cents"] == -123
    assert delta["new_transfers"][0]["id"] == 2


def _build_report_from_dynamic(dynamic_result: DynamicAuditResult):  # type: ignore[no-untyped-def]
    from websec_lab.auditor.report import CombinedReport

    report = CombinedReport(
        run_id="r1",
        target_url=dynamic_result.target_url,
        static={"findings": [], "headers": {}, "permission_matrix": []},
        dynamic=dynamic_result.as_dict(),
        overall={"verdict": "vulnerable", "label": "触发", "session_status": "logged_in"},
    )
    report.run_conditions = {
        "target_url": dynamic_result.target_url,
        "final_url": dynamic_result.final_url,
        "requested_ancestor": dynamic_result.requested_probe_origin,
        "actual_probe_origin": dynamic_result.probe_origin,
        "source_matches_request": dynamic_result.probe_origin_match,
        "browser": dynamic_result.browser,
        "account": "alice",
        "defense_before": dynamic_result.defense_before,
        "defense_after": dynamic_result.defense_after,
    }
    return report
