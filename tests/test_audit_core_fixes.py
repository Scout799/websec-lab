"""Regressions for report evidence, optional scanning, and run attribution."""

import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from websec_lab.auditor import report as report_module
from websec_lab.auditor.dynamic import runner
from websec_lab.auditor.dynamic.collectors import EvidenceCollector
from websec_lab.auditor.dynamic.models import (
    ClickjackingResult,
    DynamicAuditResult,
    FrameCheckResult,
)
from websec_lab.auditor.dynamic.runner import DynamicAuditConfig, StateCheckConfig, _business_delta
from websec_lab.auditor.fetch import FetchedResponse
from websec_lab.auditor.headers import HeaderMap
from websec_lab.auditor.report import run_combined_audit, write_html_report, write_markdown_report


def test_marker_attribution_excludes_other_concurrent_transactions():
    marker = "a" * 32
    before = {"balance_cents": 100000, "transfers": [], "grants": []}
    unrelated = {"id": 1, "amount_cents": 500, "audit_run_id": None}
    after = {"balance_cents": 99500, "transfers": [unrelated], "grants": []}
    delta = _business_delta(before, after, marker)
    assert delta.changed is True
    assert delta.attributed_changed is False
    assert delta.unrelated_transfers == [unrelated]
    own = {"id": 2, "amount_cents": 123, "audit_run_id": marker}
    after["transfers"].append(own)
    delta = _business_delta(before, after, marker)
    assert delta.attributed_changed is True
    assert delta.attributed_transfers == [own]
    assert delta.attribution_basis == "audit_run_id"


def stub_report_inputs(monkeypatch, target):
    document = {"url": target, "status": 200, "headers": {}}
    dynamic = DynamicAuditResult(
        run_id="fedcba987654",
        target_url=target,
        final_url=target,
        final_url_stage="framing_probe",
        probe_origin="http://127.0.0.1:5200",
        framing=FrameCheckResult(
            ancestor="http://127.0.0.1:5200",
            verdict="allowed",
            signals={"document_response": document},
        ),
    )
    monkeypatch.setattr(
        report_module,
        "fetch_response",
        lambda url: FetchedResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers=HeaderMap(),
            set_cookies=(),
        ),
    )
    monkeypatch.setattr(report_module, "run_dynamic_audit", lambda config: dynamic)
    return dynamic


def test_signals_use_the_real_nested_api_response(monkeypatch):
    target = "http://127.0.0.1:5100/login?lab_run=" + "a" * 32
    stub_report_inputs(monkeypatch, target)
    payload = {"events": [{"type": "load"}], "analysis": {"event_count": 1}}
    monkeypatch.setattr(
        report_module,
        "local_get",
        lambda *args, **kw: SimpleNamespace(
            raise_for_status=lambda: None,
            json=lambda: payload,
        ),
    )
    report = run_combined_audit(
        target,
        ["http://127.0.0.1:5200"],
        state_check=StateCheckConfig("http://127.0.0.1:5100", "alice", "token"),
    )
    assert report.signals["collection_status"] == "collected"
    assert report.signals["event_count"] == 1


def test_disabled_signals_do_not_query_api_with_business_marker(monkeypatch):
    target = "http://127.0.0.1:5100/login?lab_run=" + "a" * 32
    stub_report_inputs(monkeypatch, target)
    monkeypatch.setattr(
        report_module, "local_get", lambda *args, **kw: pytest.fail("unexpected query")
    )
    report = run_combined_audit(
        target,
        [],
        collect_signals=False,
        state_check=StateCheckConfig("http://127.0.0.1:5100", "alice", "token"),
    )
    assert report.signals == {"collection_status": "not_collected"}


@pytest.mark.parametrize("scan_raises", [True, False])
def test_optional_scan_preserves_main_results_and_runs_before_action(
    monkeypatch, tmp_path, scan_raises
):
    events = []
    session = MagicMock()
    session.resolved.describe.return_value = {"name": "stub", "engine": "chromium"}
    session.version = "1"
    session.viewport_description.return_value = {"profile": "desktop"}
    monkeypatch.setattr(runner, "BrowserSession", lambda **kwargs: session)
    monkeypatch.setattr(
        runner, "_start_harness", lambda port: ("http://127.0.0.1:5200", MagicMock())
    )
    collector = SimpleNamespace(
        evidence_dir=tmp_path,
        phase="startup",
        console=[],
        network=[],
        documents=[],
        csp_violations=[],
        page_errors=[],
        network_truncated=False,
        dump_logs=lambda: None,
        preserve_failure=lambda *args: None,
    )
    monkeypatch.setattr(runner, "EvidenceCollector", lambda **kwargs: collector)

    def framing(*args):
        events.append("framing")
        return FrameCheckResult(
            "http://127.0.0.1:5200",
            "allowed",
            signals={
                "loaded_frame_url": "http://127.0.0.1:5100/lab/quick-transfer",
            },
        )

    def scan(*args):
        events.append("scan")
        if scan_raises:
            raise RuntimeError("optional screenshot unavailable")
        return [{"selector": "#confirm"}], None

    def click(*args):
        events.append("click")
        return ClickjackingResult(True, False, False)

    monkeypatch.setattr(runner, "_check_framing", framing)
    monkeypatch.setattr(runner, "_scan_hijack_points", scan)
    monkeypatch.setattr(runner, "_check_clickjacking", click)
    phases = []
    result = runner.run_dynamic_audit(
        DynamicAuditConfig(
            target_url="http://127.0.0.1:5100/lab/quick-transfer",
            clickjacking=True,
            evidence_root=tmp_path,
            progress=phases.append,
        )
    )
    assert events == ["framing", "scan", "click"]
    assert phases == ["framing", "hijack_points", "click"]
    assert result.errors == [] and result.warnings
    assert result.framing.verdict == "allowed"
    assert result.final_url.endswith("/lab/quick-transfer")
    assert result.final_url_stage == "framing_probe"
    saved = json.loads((Path(result.evidence_dir) / "result.json").read_text(encoding="utf-8"))
    assert saved["evidence_files"] == result.evidence_files
    assert saved["warnings"] == result.warnings


def test_warning_report_retains_verdict_and_redacts_cookies(monkeypatch, tmp_path):
    target = "http://127.0.0.1:5100/login"
    dynamic = stub_report_inputs(monkeypatch, target)
    dynamic.warnings = ["候选控件截图失败"]
    report = run_combined_audit(target, [dynamic.probe_origin])
    assert report.overall["verdict"] == "embeddable"
    report.static["headers"]["set-cookie"] = ["session=secret-value; HttpOnly"]
    report.static["cookies"] = [{"raw": "session=secret-value; HttpOnly"}]
    assert "secret-value" not in json.dumps(report.as_dict())
    html = write_html_report(report, tmp_path / "report.html").read_text(encoding="utf-8")
    assert "检查提示" in html
    assert dynamic.warnings[0] in html
    assert "候选控件截图失败" in write_markdown_report(report, tmp_path / "report.md").read_text(
        encoding="utf-8"
    )


@pytest.mark.parametrize("marked", [True, False])
def test_real_template_renders_business_delta_attribution(monkeypatch, tmp_path, marked):
    target = "http://127.0.0.1:5100/lab/quick-transfer"
    dynamic = stub_report_inputs(monkeypatch, target)
    marker = "a" * 32 if marked else None
    own_transfer = {
        "id": 10,
        "amount_cents": 123,
        "recipient": "bob",
        "note": "audit probe",
        "audit_run_id": marker,
    }
    own_grant = {
        "id": 20,
        "client_name": "Audit Client",
        "scope": "profile.read",
        "audit_run_id": marker,
    }
    unrelated_transfer = {
        "id": 11,
        "amount_cents": 456,
        "recipient": "merchant",
        "note": "unrelated",
        "audit_run_id": None,
    }
    delta = _business_delta(
        {"balance_cents": 100000, "transfers": [], "grants": []},
        {
            "balance_cents": 99421,
            "transfers": [own_transfer, unrelated_transfer],
            "grants": [own_grant],
        },
        marker,
    )
    dynamic.clickjacking = ClickjackingResult(
        clicked=True,
        iframe_reloaded=True,
        sensitive_action_triggered=delta.attributed_changed,
        business_delta=delta,
    )
    report = run_combined_audit(target, [dynamic.probe_origin])
    html = write_html_report(report, tmp_path / "report.html").read_text(encoding="utf-8")
    assert "业务变化明细" in html
    assert "Audit Client" in html and "bob" in html
    if marked:
        compact = " ".join(html.split())
        assert marker in html
        assert "本次关联转账 1 笔" in compact
        assert "关联授权 1 项" in compact
        assert "同期未关联转账 1 笔" in compact
        assert "未关联授权 0 项" in compact
    else:
        assert "归因依据为旧版隔离验证窗口，未提供操作关联编号。" in html


def test_collector_preserves_phase_and_redacts_document_credentials(tmp_path):
    page = MagicMock()
    collector = EvidenceCollector(page, tmp_path)
    collector.phase = "framing"
    response = SimpleNamespace(
        request=SimpleNamespace(resource_type="document", method="GET"),
        url="http://127.0.0.1:5100/login",
        status=200,
        frame=SimpleNamespace(url="http://127.0.0.1:5100/login", parent_frame=None),
        headers_array=lambda: [{"name": "Set-Cookie", "value": "session=secret-value; HttpOnly"}],
    )
    collector._on_response(response)
    assert collector.documents[0]["phase"] == "framing"
    assert collector.documents[0]["timestamp"]
    assert "secret-value" not in json.dumps(collector.documents)


def test_candidate_scan_handles_escaped_ids_occlusion_and_viewport():
    from playwright.sync_api import sync_playwright

    from websec_lab.auditor.hijack_points import scan_hijackable_elements
    from websec_lab.browser import discover_browsers

    browsers = [item for item in discover_browsers() if item.channel in {"chrome", "msedge"}]
    if not browsers:
        pytest.skip("No local Chromium-family browser installed")
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(
            executable_path=str(browsers[0].executable_path), headless=True
        )
        page = browser.new_page(viewport={"width": 800, "height": 600})
        page.set_content("""
            <button id="pay:confirm" style="position:absolute;left:20px;top:20px">PAY</button>
            <button id="covered" style="position:absolute;left:20px;top:100px">DELETE</button>
            <div style="position:absolute;left:0;top:90px;width:300px;
                height:80px;background:white"></div>
            <button id="offscreen" style="position:absolute;top:1400px">TRANSFER</button>
            <button id="inactive" aria-disabled="true"
                style="position:absolute;top:200px">PAY</button>
        """)
        points = scan_hijackable_elements(page)
        assert [page.locator(point["selector"]).get_attribute("id") for point in points] == [
            "pay:confirm"
        ]
        assert points[0]["risk"] == "high"
        browser.close()
