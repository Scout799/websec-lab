"""Batch validation, persistence, isolation, compatibility and real browser checks."""

import json
import threading
import time
from dataclasses import replace
from pathlib import Path

import pytest
from requests import RequestException

from websec_lab.auditor import batch
from websec_lab.auditor.batch import BatchManager, BatchSpec, execute_case, isolated_lab, summarize
from websec_lab.auditor.batch_console import batch_blueprint
from websec_lab.browser import BrowserInstallation
from websec_lab.config import load_settings
from websec_lab.transport import local_get


@pytest.fixture
def settings(tmp_path):
    return replace(
        load_settings(),
        artifact_dir=tmp_path / "artifacts",
        database_path=tmp_path / "ordinary-bank.sqlite3",
        log_dir=tmp_path / "logs",
    )


@pytest.fixture
def fake_browser(monkeypatch):
    monkeypatch.setattr(batch, "browser_choices", lambda: [{"channel": "chrome", "name": "Chrome"}])


def wait_for(manager, batch_id, timeout=8):
    until = time.monotonic() + timeout
    while time.monotonic() < until:
        record = manager.get(batch_id)
        if record["status"] in batch.TERMINAL:
            return record
        time.sleep(0.02)
    pytest.fail(f"batch did not finish: {manager.get(batch_id)}")


def one_case(**kwargs):
    return BatchSpec(
        profiles=("none",),
        scenarios=("overlay",),
        browsers=("chrome",),
        include_legit=False,
        include_normal=False,
        **kwargs,
    )


def test_browser_choices_deduplicate_channels_and_prefer_native(monkeypatch):
    monkeypatch.setattr(
        batch,
        "discover_browsers",
        lambda: [
            BrowserInstallation(
                "Bundled Chromium", "chrome", Path("cache/chrome.exe"), "playwright-cache"
            ),
            BrowserInstallation("Edge", "msedge", Path("native/edge.exe"), "windows-default"),
            BrowserInstallation(
                "Native Chrome", "chrome", Path("native/chrome.exe"), "windows-default"
            ),
            BrowserInstallation(
                "Another Chromium", "chrome", Path("cache2/chrome.exe"), "playwright-cache"
            ),
            BrowserInstallation(
                "Firefox", "firefox", Path("cache/firefox.exe"), "playwright-cache"
            ),
        ],
    )
    assert batch.browser_choices() == [
        {"channel": "chrome", "name": "Native Chrome"},
        {"channel": "msedge", "name": "Edge"},
        {"channel": "firefox", "name": "Firefox"},
    ]


def result(case, **kwargs):
    return {
        **case,
        "ok": True,
        "status": "confirmed",
        "errors": [],
        "business_triggered": True,
        "attack_triggered": True if case["kind"] == "attack" else None,
        "verification_valid": True,
        "duration_s": 1.0,
        "report_ready": False,
        **kwargs,
    }


def test_spec_expands_controls_once_per_condition(fake_browser):
    spec = BatchSpec(profiles=("none", "xfo-deny"), scenarios=("overlay", "clip"), repeats=2)
    spec.validate()
    assert spec.case_count == len(spec.cases()) == 16
    assert len({case["case_id"] for case in spec.cases()}) == 16
    assert sum(case["kind"] == "legit" for case in spec.cases()) == 4


@pytest.mark.parametrize(
    "changes",
    [
        {"profiles": ("https-samesite-none",)},
        {"profiles": ("outside",)},
        {"browsers": ("not-installed",)},
        {"scenarios": ("arbitrary-script",)},
        {"repeats": True},
        {"repeats": 0},
        {"repeats": 6},
        {"viewports": ()},
        {"scenarios": ("overlay", "overlay")},
        {"sources": ("external",)},
    ],
)
def test_spec_rejects_invalid_before_launch(fake_browser, changes):
    with pytest.raises(ValueError):
        replace(one_case(), **changes).validate()


def test_trace_and_case_caps(fake_browser):
    with pytest.raises(ValueError, match="Trace"):
        BatchSpec(
            profiles=("none", "xfo-deny"),
            scenarios=("overlay", "clip", "multistep"),
            viewports=("desktop", "mobile"),
            repeats=2,
            trace=True,
        ).validate()


def test_worker_continues_after_case_failure_and_persists(settings, fake_browser, monkeypatch):
    def executor(case, *args, **kwargs):
        if case["profile"] == "none":
            return result(
                case,
                ok=False,
                status="error",
                errors=["browser failed"],
                business_triggered=None,
                attack_triggered=None,
            )
        return result(case, business_triggered=False, attack_triggered=False, status="blocked")

    monkeypatch.setattr(batch, "execute_case", executor)
    manager = BatchManager(settings)
    spec = replace(one_case(), profiles=("none", "xfo-deny"))
    batch_id = manager.submit(spec)
    record = wait_for(manager, batch_id)
    assert record["status"] == "partial"
    assert record["completed"] == 2
    assert record["summary"]["totals"]["failed"] == 1
    assert BatchManager(settings).get(batch_id)["rows"] == record["rows"]
    assert not settings.database_path.exists()


def test_cancel_and_duplicate_keep_finished_case(settings, fake_browser, monkeypatch):
    entered, release = threading.Event(), threading.Event()

    def executor(case, *args, **kwargs):
        entered.set()
        release.wait(3)
        return result(case)

    monkeypatch.setattr(batch, "execute_case", executor)
    manager = BatchManager(settings)
    spec = replace(one_case(), repeats=3)
    batch_id = manager.submit(spec)
    assert entered.wait(2)
    assert manager.submit(spec) == batch_id
    assert manager.cancel(batch_id)
    release.set()
    record = wait_for(manager, batch_id)
    assert record["status"] == "cancelled"
    assert record["completed"] == len(record["rows"]) == 1


def test_restart_marks_old_running_interrupted(settings):
    folder = settings.artifact_dir / "batches" / ("a" * 12)
    folder.mkdir(parents=True)
    (folder / "batch.json").write_text(
        json.dumps(
            {
                "batch_id": "a" * 12,
                "status": "running",
                "rows": [{"case_id": "c0001"}],
                "created_at": "x",
            }
        ),
        encoding="utf-8",
    )
    restored = BatchManager(settings).get("a" * 12)
    assert restored["status"] == "interrupted"
    assert restored["rows"] == [{"case_id": "c0001"}]


def test_recommendation_requires_complete_observed_attack_and_both_controls():
    attack = result(
        {"kind": "attack", "profile": "p"},
        attack_triggered=False,
        business_triggered=False,
        status="blocked",
    )
    legit = result({"kind": "legit", "profile": "p"}, legitimate_business_triggered=True)
    normal = result({"kind": "normal", "profile": "p"}, normal_business_triggered=True)
    assert not summarize([attack, legit], 3)["recommendations"][0]["satisfies_test_set"]
    assert summarize([attack, legit, normal], 3)["recommendations"][0]["satisfies_test_set"]
    invalid = {**attack, "verification_valid": False}
    assert not summarize([invalid, legit, normal], 3)["recommendations"][0]["satisfies_test_set"]
    failed = {**normal, "ok": False, "status": "error", "business_triggered": None}
    assert not summarize([attack, legit, failed], 3)["recommendations"][0]["satisfies_test_set"]
    boundary = result(
        {"kind": "attack", "profile": "p"},
        source_role="boundary",
        status="unknown",
        business_triggered=None,
        verification_valid=False,
    )
    assert summarize([attack, legit, normal, boundary], 4)["recommendations"][0][
        "satisfies_test_set"
    ]


def test_source_expansion_preserves_control_counts(fake_browser):
    spec = replace(
        one_case(),
        sources=("attacker", "partner", "same-origin"),
        include_legit=True,
        include_normal=True,
    )
    spec.validate()
    assert len(spec.cases()) == spec.case_count == 5
    assert {case["source"] for case in spec.cases() if case["kind"] == "attack"} == {
        "attacker",
        "partner",
        "same-origin",
    }


def test_isolated_lab_binds_configured_origins_and_closes_servers(settings):
    origin = None
    with isolated_lab(settings, "csp-partner-allowlist") as lab:
        origins = lab["origins"]
        origin = origins["victim"]
        response = local_get(
            origin + "/api/test/state/alice",
            headers={"X-Websec-Test-Token": lab["token"]},
            timeout=3,
        )
        assert response.json()["account"]["balance_cents"] == 100000
        assert (
            origins["partner"]
            in local_get(origin + "/login", timeout=3).headers["Content-Security-Policy"]
        )
        assert local_get(
            origins["attacker"] + "/probe/embed?target=" + origin + "/login", timeout=3
        ).ok
        assert lab["settings"].database_path != settings.database_path
    assert not settings.database_path.exists()
    with pytest.raises(RequestException):
        local_get(origin + "/healthz", timeout=0.2)


def test_batch_web_routes_downloads_and_path_limits(settings, fake_browser, monkeypatch):
    from websec_lab.auditor import create_app

    monkeypatch.setattr(batch, "execute_case", lambda case, *args, **kwargs: result(case))
    app = create_app(settings=settings, test_config={"TESTING": True})
    if "audit_batches" not in app.blueprints:
        app.register_blueprint(batch_blueprint)
    client = app.test_client()
    assert client.get("/audit/experiments").status_code == 200
    invalid = client.post("/audit/experiments", data={"profiles": "none", "browsers": "remote"})
    assert invalid.status_code == 400
    submitted = client.post(
        "/audit/experiments",
        data={
            "profiles": "none",
            "scenarios": "overlay",
            "browsers": "chrome",
            "viewports": "desktop",
            "repeats": "1",
        },
    )
    assert submitted.status_code == 302
    batch_id = submitted.location.rsplit("/", 1)[1]
    wait_for(batch.get_manager(settings), batch_id)
    assert client.get(submitted.location).status_code == 200
    assert client.get(submitted.location + "/status").get_json()["status"] == "done"
    for fmt in ("json", "csv", "md"):
        response = client.get(submitted.location + "/download/" + fmt)
        assert response.status_code == 200
        assert "attachment" in response.headers["Content-Disposition"]
    assert client.get("/audit/experiments/not-a-valid-id").status_code == 404
    assert client.get(submitted.location + "/case/c0001").status_code == 404
    assert client.get(submitted.location + "/download/storage_state.json").status_code == 404


def test_private_trace_is_not_served_even_when_archive_exists(settings, fake_browser, monkeypatch):
    from websec_lab.auditor import create_app

    def executor(case, _settings, directory, **kwargs):
        folder = directory / "report"
        folder.mkdir(parents=True)
        archive = directory / "trace.zip"
        archive.write_bytes(b"private DOM token and filled password")
        for fmt in ("html", "md"):
            (folder / f"report.{fmt}").write_text("public report", encoding="utf-8")
        (folder / "report.json").write_text(
            json.dumps(
                {"dynamic": {"trace_public": False}, "evidence": {"trace.zip": str(archive)}}
            ),
            encoding="utf-8",
        )
        return result(case, report_ready=True)

    monkeypatch.setattr(batch, "execute_case", executor)
    app = create_app(settings=settings, test_config={"TESTING": True})
    if "audit_batches" not in app.blueprints:
        app.register_blueprint(batch_blueprint)
    batch_id = batch.get_manager(settings).submit(one_case(trace=True))
    wait_for(batch.get_manager(settings), batch_id)
    client = app.test_client()
    for suffix in ("trace.zip", "zip", "../trace.zip"):
        response = client.get(f"/audit/experiments/{batch_id}/case/c0001/{suffix}")
        assert response.status_code == 404
        assert b"filled password" not in response.data


@pytest.mark.parametrize(
    "steps",
    [
        [],
        [{"clicked": True, "aligned": True}],
        [
            {
                "clicked": True,
                "aligned": True,
                "hit_match": False,
                "observed_target": {"trusted": True},
            }
        ],
        [
            {
                "clicked": True,
                "aligned": True,
                "hit_match": True,
                "observed_target": {"trusted": False},
            }
        ],
    ],
)
def test_unobserved_or_missed_click_never_validates_a_defense(steps):
    dynamic = {
        "clickjacking": {
            "clicked": True,
            "sensitive_action_triggered": False,
            "state_before": {"balance_cents": 100000},
            "state_after": {"balance_cents": 100000},
            "steps": steps,
        }
    }
    assert not batch._valid_verification(dynamic, "allowed", {})


def test_real_matching_click_and_observed_gate_validate_negative_result():
    dynamic = {
        "clickjacking": {
            "clicked": True,
            "sensitive_action_triggered": False,
            "state_before": {"balance_cents": 100000},
            "state_after": {"balance_cents": 100000},
            "steps": [
                {
                    "clicked": True,
                    "aligned": True,
                    "hit_match": True,
                    "observed_target": {"trusted": True},
                }
            ],
        }
    }
    assert batch._valid_verification(dynamic, "allowed", {})
    assert batch._valid_verification({"clickjacking": {}}, "blocked", {})
    assert batch._valid_verification(
        {"clickjacking": {}},
        "allowed",
        {"cause": "confirmation_required", "confidence": "observed"},
    )


@pytest.mark.parametrize(
    "profile,kind,expected",
    [
        ("none", "attack", True),
        ("xfo-deny", "attack", False),
        ("csp-partner-allowlist", "legit", True),
        ("xfo-deny", "legit", False),
        ("xfo-deny", "normal", True),
    ],
)
def test_real_browser_business_controls(settings, tmp_path, profile, kind, expected):
    installed = batch.browser_choices()
    if not installed:
        pytest.skip("A local browser is required for isolated batch validation")
    case = {
        "case_id": "c0001",
        "kind": kind,
        "profile": profile,
        "scenario": (
            "overlay"
            if kind == "attack"
            else "partner-payment" if kind == "legit" else "direct-payment"
        ),
        "browser": installed[0]["channel"],
        "viewport": "desktop",
        "repeat": 1,
    }
    row = execute_case(case, settings, tmp_path / "case")
    assert row["ok"], row
    assert row["business_triggered"] is expected, row
    assert row["report_ready"]
    assert not settings.database_path.exists()
    report = json.loads((tmp_path / "case/report/report.json").read_text(encoding="utf-8"))
    assert report["run_conditions"]["kind"] == kind
    before = report["dynamic"]["clickjacking"]["state_before"]
    after = report["dynamic"]["clickjacking"]["state_after"]
    assert before["balance_cents"] == 100000
    assert after["balance_cents"] == (99877 if expected else 100000)
