"""Exercise the browser form, real worker, and published report endpoints."""

import json
import re
import socket
import threading

import pytest
import yaml
from playwright.sync_api import expect, sync_playwright
from werkzeug.serving import make_server

from websec_lab.browser import discover_browsers
from websec_lab.config import load_settings
from websec_lab.extensions import db
from websec_lab.services import create_app
from websec_lab.victim.services import seed_lab_data

CHROMIUM_CHANNELS = [
    browser.channel for browser in discover_browsers() if browser.channel in {"chrome", "msedge"}
]
pytestmark = pytest.mark.skipif(
    not CHROMIUM_CHANNELS, reason="A system Chromium browser is needed for console E2E"
)


@pytest.fixture
def console_lab(tmp_path, monkeypatch):
    """Keep all services, SQLite state, and evidence in this test's workspace."""
    reservations = {}
    for name in ("victim", "attacker", "partner", "auditor"):
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        reservations[name] = sock

    base = load_settings()
    raw = yaml.safe_load(base.source_path.read_text(encoding="utf-8"))
    origins = {}
    for name, sock in reservations.items():
        port = sock.getsockname()[1]
        origins[name] = f"http://127.0.0.1:{port}"
        raw["services"][name].update(port=port, public_origin=origins[name])
    raw["storage"] = {
        "database_path": str(tmp_path / "victim.sqlite3"),
        "artifact_dir": str(tmp_path / "artifacts"),
        "log_dir": str(tmp_path / "logs"),
    }
    config = tmp_path / "lab.yaml"
    config.write_text(yaml.safe_dump(raw, allow_unicode=True), encoding="utf-8")
    monkeypatch.setenv("WEBSEC_CONFIG", str(config))
    monkeypatch.delenv("WEBSEC_TEST_API_TOKEN", raising=False)
    monkeypatch.delenv("WEBSEC_DEFENSE_PROFILE", raising=False)
    settings = load_settings(config)

    apps = []
    servers = []
    try:
        for name, sock in reservations.items():
            app = create_app(name, settings=settings)
            apps.append(app)
            if name == "victim":
                with app.app_context():
                    db.create_all()
                    seed_lab_data()
            sock.close()
            server = make_server("127.0.0.1", settings.service(name).port, app, threaded=True)
            servers.append(server)
            threading.Thread(target=server.serve_forever, daemon=True).start()
        yield origins, settings.artifact_dir
    finally:
        for sock in reservations.values():
            sock.close()
        for server in reversed(servers):
            server.shutdown()
            server.server_close()
        for app in apps:
            if "sqlalchemy" in app.extensions:
                with app.app_context():
                    db.session.remove()
                    db.engine.dispose()


def test_form_to_real_worker_to_downloaded_reports(console_lab):
    origins, artifacts = console_lab
    auditor = origins["auditor"]
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(channel=CHROMIUM_CHANNELS[0], headless=True)
        page = browser.new_page()
        try:
            response = page.goto(auditor + "/audit")
            assert response.status == 200
            page.locator('[name="click"]').check()
            page.locator('[name="defense"]').select_option("xfo-deny")
            page.locator('[name="browsers"]').select_option(CHROMIUM_CHANNELS[:2])
            page.locator('[name="signals"]').check()
            with page.expect_navigation() as navigation:
                page.get_by_role("button", name="运行审计").click()
            assert navigation.value.status == 200
            expect(page.locator("#task-panel")).to_be_visible()
            expect(page.locator("#task-phase")).to_have_text(
                re.compile(r"^(完成|部分完成|失败|中断)$"), timeout=90_000
            )
            expect(page.locator("#task-open")).to_be_visible(timeout=90_000)

            task_id = page.locator("#task-panel").get_attribute("data-task-id")
            task = page.request.get(f"{auditor}/audit/task/{task_id}").json()
            assert task["status"] == "done", task
            reports = sorted((artifacts / "reports").glob("*/report.json"))
            assert len(reports) == len(CHROMIUM_CHANNELS[:2])
            for path in reports:
                report = json.loads(path.read_text(encoding="utf-8"))
                assert report["overall"]["verdict"] == "protected", report["dynamic"]
                assert report["consistency"]["source_matches_request"] is True
                assert not report["dynamic"]["errors"]
                assert report["dynamic"]["final_url"] != origins["victim"] + "/dashboard"
                events = report["signals"]["events"]
                assert report["signals"]["event_count"] == len(events)
                assert report["signals"]["collection_status"] == (
                    "collected" if events else "collected_empty"
                )
                run_id = report["run_id"]
                assert path.parent.name == run_id
                assert page.request.get(f"{auditor}/audit/{run_id}").ok
                for fmt in ("html", "json", "md"):
                    download = page.request.get(f"{auditor}/audit/download/{run_id}/{fmt}")
                    assert download.ok
                    assert "attachment" in download.headers["content-disposition"]
            protected_id = next(
                item["run_id"]
                for item in task["reports"]
                if item["browser"] == CHROMIUM_CHANNELS[0]
            )
            page.screenshot(path=str(artifacts.parent / "audit-task-completed.png"), full_page=True)
            page.locator("#task-open").click()
            expect(page.get_by_role("heading", name="WebSec 点击劫持审计报告")).to_be_visible()

            # A second task verifies real business attribution through the same UI.
            page.goto(auditor + "/audit")
            page.locator('[name="click"]').check()
            page.locator('[name="defense"]').select_option("none")
            page.locator('[name="browsers"]').select_option(CHROMIUM_CHANNELS[0])
            page.locator('[name="signals"]').check()
            page.get_by_role("button", name="运行审计").click()
            expect(page.locator("#task-phase")).to_have_text(
                re.compile(r"^(完成|部分完成|失败|中断)$"), timeout=90_000
            )
            expect(page.locator("#task-open")).to_be_visible(timeout=90_000)
            task_id = page.locator("#task-panel").get_attribute("data-task-id")
            task = page.request.get(f"{auditor}/audit/task/{task_id}").json()
            assert task["status"] == "done", task
            vulnerable_id = task["run_id"]
            vulnerable = page.request.get(f"{auditor}/audit/download/{vulnerable_id}/json").json()
            assert vulnerable["overall"]["verdict"] == "vulnerable", vulnerable
            delta = vulnerable["dynamic"]["clickjacking"]["business_delta"]
            assert delta["attributed_changed"] is True
            assert delta["attribution_basis"] == "audit_run_id"
            assert delta["balance_delta_cents"] == -123
            assert len(delta["attributed_transfers"]) == 1
            assert delta["unrelated_transfers"] == []
            assert delta["attributed_transfers"][0]["audit_run_id"] == delta["audit_run_id"]

            page.goto(f"{auditor}/audit/{vulnerable_id}")
            proof = page.locator("#audit-proof")
            expect(proof.get_by_role("heading", name="业务结果")).to_be_visible()
            expect(proof.locator('[data-testid="balance-before"]')).to_have_text("1000.00 元")
            expect(proof.locator('[data-testid="balance-after"]')).to_have_text("998.77 元")
            expect(proof.locator('[data-testid="attributed-transfer"]')).to_contain_text(
                delta["audit_run_id"]
            )
            requests = page.locator("#request-evidence")
            expect(requests).to_contain_text("POST")
            expect(requests).to_contain_text("200")
            expect(requests).to_contain_text("/lab/quick-transfer")
            with page.expect_download() as evidence_download:
                page.get_by_role("link", name="下载本次原始证据 JSON").first.click()
            exported_text = evidence_download.value.path().read_text(encoding="utf-8")
            exported = json.loads(exported_text)
            assert delta["audit_run_id"] in exported_text
            assert exported["requests"][0]["method"] == "POST"
            assert exported["requests"][0]["status"] == 200
            page.screenshot(path=str(artifacts.parent / "audit-proof.png"), full_page=True)

            page.goto(auditor + "/audit")
            comparison_form = page.locator('form[action="/audit/compare"]')
            expect(comparison_form).to_be_visible()
            comparison_form.locator('[name="before"]').select_option(vulnerable_id)
            comparison_form.locator('[name="after"]').select_option(protected_id)
            comparison_form.locator('button[type="submit"]').click()
            expect(page.get_by_role("heading", name="配置前后对照", exact=True)).to_be_visible()
            expect(page.get_by_text("余额差值", exact=False).first).to_be_visible()
            summary_url = page.get_by_role("link", name="下载对照摘要").get_attribute("href")
            summary = page.request.get(auditor + summary_url)
            assert summary.ok
            assert "attachment" in summary.headers["content-disposition"]
            assert "本次业务归因" in summary.text()
            images = page.locator(".comparison-shots img")
            assert images.count() > 0
            for image in images.all():
                evidence = page.request.get(auditor + image.get_attribute("src"))
                assert evidence.ok
                assert evidence.headers["content-type"].startswith("image/png")
            page.screenshot(path=str(artifacts.parent / "audit-comparison.png"), full_page=True)
        finally:
            browser.close()
