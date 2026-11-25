"""Round-3 regressions: browser/viewport selection, dual-channel states,
and before/after comparison."""

from pathlib import Path

from websec_lab.auditor.compare import compare_reports, comparison_markdown

# ---- browser discovery (R3-1) ------------------------------------------------


def test_console_lists_installed_browsers() -> None:
    from websec_lab.auditor import create_app as create_auditor_app

    app = create_auditor_app(test_config={"TESTING": True})
    client = app.test_client()
    page = client.get("/audit")
    body = page.get_data(as_text=True)

    assert page.status_code == 200
    assert 'name="browsers"' in body
    assert 'name="viewport"' in body
    assert 'name="signals"' in body
    # Chrome should always be present on a machine that runs the lab.
    assert "chrome" in body


def test_invalid_browser_rejected_before_run() -> None:
    from websec_lab.auditor.audit_console import _validate_inputs

    problem = _validate_inputs(
        "http://127.0.0.1:5100/x",
        "http://127.0.0.1:5200",
        "alice",
        "keep",
        False,
        browsers_raw="safari",
        viewport="desktop",
    )
    assert problem and "safari" in problem

    problem = _validate_inputs(
        "http://127.0.0.1:5100/x",
        "http://127.0.0.1:5200",
        "alice",
        "keep",
        False,
        browsers_raw="chrome,firefox",
        viewport="wide",
    )
    assert problem and "wide" in problem


# ---- dual-channel states (R3-2) -----------------------------------------------


def test_signal_collection_four_states() -> None:
    """not_collected / failed / collected_empty / collected are distinct."""

    from websec_lab.auditor.report import CombinedReport

    not_collected = CombinedReport(run_id="a", target_url="http://x/1")
    assert not_collected.signals == {}  # 构造时为空，run 后写四态

    failed = CombinedReport(run_id="b", target_url="http://x/2")
    failed.signals = {"collection_status": "failed", "error": "boom"}
    assert failed.signals["collection_status"] == "failed"

    empty = CombinedReport(run_id="c", target_url="http://x/3")
    empty.signals = {"collection_status": "collected_empty", "event_count": 0}
    assert empty.signals["collection_status"] == "collected_empty"

    full = CombinedReport(run_id="d", target_url="http://x/4")
    full.signals = {"collection_status": "collected", "event_count": 5}
    assert full.signals["collection_status"] == "collected"


# ---- before/after comparison (R3-3) --------------------------------------------


def _report(defense: str, xfo: str | None, verdict: str, run_id: str) -> dict:
    return {
        "run_id": run_id,
        "target_url": "http://127.0.0.1:5100/lab/quick-transfer",
        "created_at": "2026-11-25T00:00:00+00:00",
        "run_conditions": {"defense_before": defense, "defense_after": defense},
        "consistency": {
            "static_framing": "blocked" if xfo else "allowed",
            "dynamic_framing": "blocked" if xfo else "allowed",
        },
        "overall": {
            "verdict": verdict,
            "label": verdict,
            "clickjacking_triggered": verdict == "vulnerable",
        },
        "static": {"headers": ({"x-frame-options": [xfo]} if xfo else {})},
        "dynamic": {
            "clickjacking": {
                "business_delta": {
                    "balance_delta_cents": -123 if verdict == "vulnerable" else 0,
                    "new_transfers": (
                        [{"id": 9, "recipient": "bob", "amount_cents": 123, "note": "快捷转账实验"}]
                        if verdict == "vulnerable"
                        else []
                    ),
                    "note": "x",
                }
            }
        },
    }


def test_compare_reports_diffs_defense_change() -> None:
    before = _report("none", None, "vulnerable", "run-a")
    after = _report("xfo-deny", "DENY", "protected", "run-b")

    comparison = compare_reports(before, after)

    assert comparison["same_target"] is True
    items = {row["item"]: row for row in comparison["rows"]}
    assert items["防御配置"]["before"] == "none"
    assert items["防御配置"]["after"] == "xfo-deny"
    assert items["X-Frame-Options"]["after"] == "DENY"
    assert items["动态嵌入判定"]["before"] == "allowed"
    assert items["动态嵌入判定"]["after"] == "blocked"
    assert "动态嵌入判定" in comparison["differences"]
    assert "防御配置" in comparison["differences"]


def test_compare_handles_old_reports_without_fields() -> None:
    """Old JSON without run_conditions / business_delta still loads."""

    old_style = {
        "run_id": "legacy",
        "target_url": "http://127.0.0.1:5100/x",
        "overall": {"verdict": "vulnerable", "label": "x"},
        "static": {"headers": {}},
    }
    comparison = compare_reports(old_style, old_style)
    assert comparison["differences"] == []
    assert comparison["same_target"] is True


def test_comparison_markdown_renders(tmp_path: Path) -> None:
    comparison = compare_reports(
        _report("none", None, "vulnerable", "run-a"),
        _report("xfo-deny", "DENY", "protected", "run-b"),
    )
    text = comparison_markdown(comparison)

    assert text.startswith("# 配置前后对照摘要")
    assert "run-a" in text and "run-b" in text
    assert "变化项" in text


def test_compare_endpoint_requires_existing_reports() -> None:
    from websec_lab.auditor import create_app as create_auditor_app

    app = create_auditor_app(test_config={"TESTING": True})
    client = app.test_client()
    response = client.post(
        "/audit/compare",
        data={"before": "nosuch000", "after": "alsomissing"},
    )
    assert response.status_code in (400, 404)
