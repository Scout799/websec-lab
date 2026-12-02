"""Real browser form-to-matrix integration using isolated experiment services."""

import json
import threading
import zipfile
from dataclasses import replace

import pytest
from playwright.sync_api import expect, sync_playwright
from werkzeug.serving import make_server

from websec_lab.auditor import create_app
from websec_lab.auditor.batch import browser_choices, execute_case
from websec_lab.auditor.batch_console import batch_blueprint
from websec_lab.auditor.dynamic.session import resolve_browser
from websec_lab.config import load_settings

INSTALLED = browser_choices()
pytestmark = pytest.mark.skipif(not INSTALLED, reason="A system browser is needed for batch E2E")


def test_real_batch_form_matrix_reports_recommendation_and_downloads(tmp_path):
    settings = replace(
        load_settings(),
        artifact_dir=tmp_path / "artifacts",
        log_dir=tmp_path / "logs",
        database_path=tmp_path / "ordinary-bank.sqlite3",
    )
    app = create_app(settings=settings, test_config={"TESTING": True})
    if "audit_batches" not in app.blueprints:
        app.register_blueprint(batch_blueprint)
    server = make_server("127.0.0.1", 0, app, threaded=True)
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
    )
    thread.start()
    origin = f"http://127.0.0.1:{server.port}"
    with sync_playwright() as playwright:
        # The dashboard browser is independent of the selected experiment browser.
        resolved = resolve_browser(INSTALLED[0]["channel"])
        browser = getattr(playwright, resolved.engine).launch(
            executable_path=resolved.executable, headless=True
        )
        page = browser.new_page(viewport={"width": 1440, "height": 1000})
        try:
            response = page.goto(origin + "/audit/experiments")
            assert response.status == 200
            expect(page.get_by_role("heading", name="批量实验与防御对照")).to_be_visible()
            for checkbox in page.locator('[name="browsers"]').all():
                checkbox.uncheck()
            selected = INSTALLED[0]["channel"]
            page.locator(f'[name="browsers"][value="{selected}"]').check()
            expect(page.locator("#case-estimate")).to_contain_text("9 个实验案例")
            page.get_by_role("button", name="开始批量实验").click()
            expect(page.locator("#batch-status")).to_have_text("完成", timeout=150_000)
            batch_id = page.locator("#batch-progress").get_attribute("data-batch-id")
            record = page.request.get(origin + f"/audit/experiments/{batch_id}/status").json()
            assert record["completed"] == record["total"] == 9
            assert all(row["ok"] and row["report_ready"] for row in record["rows"]), record
            candidates = {row["profile"]: row for row in record["summary"]["recommendations"]}
            assert candidates["csp-partner-allowlist"]["satisfies_test_set"]
            assert not candidates["none"]["satisfies_test_set"]
            assert not candidates["xfo-deny"]["satisfies_test_set"]
            expect(page.locator("#case-rows tr")).to_have_count(9)
            assert page.locator("#matrix-container a").count() == 9
            page.screenshot(path=str(tmp_path / "batch-completed.png"), full_page=True)
            for fmt in ("json", "csv", "md"):
                download = page.request.get(
                    origin + f"/audit/experiments/{batch_id}/download/{fmt}"
                )
                assert download.ok and "attachment" in download.headers["content-disposition"]
            row = record["rows"][0]
            report = page.request.get(
                origin + f"/audit/experiments/{batch_id}/case/{row['case_id']}"
            )
            assert report.ok
            raw = page.request.get(
                origin + f"/audit/experiments/{batch_id}/case/{row['case_id']}/json"
            ).json()
            assert raw["dynamic"]["clickjacking"]["business_delta"]["audit_run_id"]
            page.locator("#filter-profile").select_option("xfo-deny")
            expect(page.locator("#case-rows tr")).to_have_count(3)
            page.set_viewport_size({"width": 390, "height": 844})
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            assert not settings.database_path.exists()
        finally:
            browser.close()
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)


@pytest.mark.parametrize("source", ["partner", "same-origin"])
def test_real_source_boundary_does_not_claim_external_vulnerability(tmp_path, source):
    settings = replace(
        load_settings(),
        artifact_dir=tmp_path / "artifacts",
        log_dir=tmp_path / "logs",
        database_path=tmp_path / "ordinary.sqlite3",
    )
    case = {
        "case_id": "c0001",
        "kind": "attack",
        "profile": "csp-partner-allowlist",
        "scenario": "overlay",
        "source": source,
        "browser": INSTALLED[0]["channel"],
        "viewport": "desktop",
        "repeat": 1,
    }
    directory = tmp_path / "case"
    row = execute_case(case, settings, directory)
    assert row["ok"] and row["business_triggered"] is True, row
    assert row["source_role"] == "boundary"
    assert row["profile_definition"]["csp_frame_ancestors"] == ["self", "partner"]
    assert row["profile_definition"]["xfo_extra"] == []
    assert row["actual_defense"]["name"] == "csp-partner-allowlist"
    assert row["origins"]["partner"] in row["actual_defense"]["csp_frame_ancestors"]
    assert row["origins"]["partner"] in row["partner_embed_origins"]
    assert json.loads(json.dumps(row["actual_defense"])) == row["actual_defense"]
    origin_name = "victim" if source == "same-origin" else source
    assert row["actual_origin"] == row["origins"][origin_name]
    raw = json.loads((directory / "report/report.json").read_text(encoding="utf-8"))
    assert raw["overall"]["verdict"] == "boundary_observed"
    assert raw["run_conditions"]["actual_probe_origin"] == row["actual_origin"]
    assert not settings.database_path.exists()


@pytest.mark.parametrize("channel", ["msedge", "firefox"])
@pytest.mark.parametrize("profile,expected", [("csp-partner-allowlist", True), ("xfo-deny", False)])
def test_legitimate_control_uses_selected_browser(tmp_path, channel, profile, expected):
    if channel not in {item["channel"] for item in INSTALLED}:
        pytest.skip(f"{channel} is not installed")
    settings = replace(
        load_settings(),
        artifact_dir=tmp_path / "artifacts",
        log_dir=tmp_path / "logs",
        database_path=tmp_path / "ordinary.sqlite3",
    )
    case = {
        "case_id": "c0001",
        "kind": "legit",
        "profile": profile,
        "scenario": "partner-payment",
        "source": "partner",
        "browser": channel,
        "viewport": "desktop",
        "repeat": 1,
    }
    row = execute_case(case, settings, tmp_path / "case")
    assert row["ok"] and row["business_triggered"] is expected, row
    assert row["dynamic_framing"] == ("allowed" if expected else "blocked"), row
    report = json.loads((tmp_path / "case/report/report.json").read_text(encoding="utf-8"))
    assert report["run_conditions"]["browser"]["channel"] == channel


@pytest.mark.parametrize("kind", ["attack", "legit"])
def test_real_trace_archive_is_private(tmp_path, kind):
    settings = replace(
        load_settings(),
        artifact_dir=tmp_path / "artifacts",
        log_dir=tmp_path / "logs",
        database_path=tmp_path / "ordinary.sqlite3",
    )
    case = {
        "case_id": "c0001",
        "kind": kind,
        "profile": "none",
        "scenario": "overlay" if kind == "attack" else "partner-payment",
        "browser": INSTALLED[0]["channel"],
        "viewport": "desktop",
        "repeat": 1,
    }
    directory = tmp_path / "case"
    row = execute_case(case, settings, directory, trace=True)
    assert row["ok"] and row["business_triggered"] is True, row
    report = json.loads((directory / "report/report.json").read_text(encoding="utf-8"))
    assert report["dynamic"]["trace_public"] is False
    assert report["dynamic"]["trace_scope"] == "local_private"
    assert zipfile.is_zipfile(report["dynamic"]["trace_path"])


def test_real_confirmation_case_separates_embedding_from_business_baselines(tmp_path):
    from websec_lab.auditor.evaluation import evaluate_cases

    settings = replace(
        load_settings(),
        artifact_dir=tmp_path / "artifacts",
        log_dir=tmp_path / "logs",
        database_path=tmp_path / "ordinary.sqlite3",
    )
    case = {
        "case_id": "c0001",
        "kind": "attack",
        "profile": "confirm-reconfirm",
        "scenario": "overlay",
        "source": "attacker",
        "browser": INSTALLED[0]["channel"],
        "viewport": "desktop",
        "repeat": 1,
    }
    row = execute_case(case, settings, tmp_path / "case")
    assert row["ok"] and row["business_triggered"] is False, row
    assert row["reference"]["expected_embedding"] is True
    assert row["reference"]["expected_business"] is False
    assert row["diagnosis"]["cause"] == "confirmation_required", row["diagnosis"]
    assert row["diagnosis"]["confidence"] == "observed"
    assert row["verification_valid"] is True
    metrics = evaluate_cases([row])["evaluations"]
    assert metrics["embedding_static"]["confusion"]["tp"] == 1
    assert metrics["business_headers_only"]["confusion"]["fp"] == 1
    assert metrics["business_full_verification"]["confusion"]["tn"] == 1
