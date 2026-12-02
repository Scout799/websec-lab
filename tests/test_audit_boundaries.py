"""Isolated normative fixtures, TLS cookie observations and public job routes."""

import json
import subprocess
import sys
import time
from dataclasses import replace
from types import SimpleNamespace

import pytest

from websec_lab.auditor import boundaries
from websec_lab.auditor.boundary_worker import run_cookie_case, run_framing_case
from websec_lab.browser import discover_browsers
from websec_lab.config import load_settings

CHANNELS = list(dict.fromkeys(item.channel for item in discover_browsers()))
CHROMIUM = next((channel for channel in CHANNELS if channel in {"chrome", "msedge"}), None)


def specification(**updates):
    result = {
        "suite": "framing",
        "browsers": [CHROMIUM or "chrome"],
        "framing_cases": ["direct-parent-allowed"],
        "repeats": 1,
    }
    result.update(updates)
    return result


def test_spec_expands_independent_cases_without_calling_a_browser():
    spec = boundaries.validate_spec(
        specification(
            suite="both",
            cookie_profiles=["strict", "none"],
            relations=["same-site", "cross-site"],
            cookie_policies=["allow", "block"],
        ),
        check_environment=False,
    )
    assert spec["total"] == 9
    assert len({case["case_id"] for case in spec["cases"]}) == 9


@pytest.mark.parametrize(
    "raw",
    [
        specification(repeats=True),
        specification(repeats=4),
        specification(suite="invalid"),
        specification(browsers=["internet-explorer"]),
        specification(framing_cases=["../../secret"]),
        specification(suite="cookies", browsers=["firefox"]),
        specification(suite="framing", browsers=["firefox"]),
        specification(
            suite="both",
            browsers=["chrome", "msedge"],
            repeats=3,
            framing_cases=list(boundaries.FRAMING_CASES),
            cookie_policies=["allow", "block"],
        ),
    ],
)
def test_invalid_or_oversized_job_is_rejected(raw):
    with pytest.raises(ValueError):
        boundaries.validate_spec(raw, check_environment=False)


def test_missing_certificates_disables_https_without_ignoring_errors(monkeypatch):
    monkeypatch.setattr(
        boundaries, "find_certificates", lambda: {"ready": False, "reason": "no TLS files"}
    )
    monkeypatch.setattr(
        boundaries, "discover_browsers", lambda: [SimpleNamespace(channel="chrome")]
    )
    with pytest.raises(ValueError, match="no TLS files"):
        boundaries.validate_spec(specification(suite="cookies", browsers=["chrome"]))


def test_preflight_browser_channels_are_deduplicated(monkeypatch):
    class Browser:
        channel = "chrome"

        def as_dict(self):
            return {"channel": "chrome", "name": "Chrome"}

    monkeypatch.setattr(boundaries, "discover_browsers", lambda: [Browser(), Browser()])
    assert len(boundaries.preflight()["browsers"]) == 1


@pytest.mark.skipif(not CHANNELS, reason="A local browser is required")
@pytest.mark.parametrize("scenario", list(boundaries.FRAMING_CASES))
def test_real_browser_framing_standards(scenario, tmp_path):
    case = {
        "suite": "framing",
        "scenario": scenario,
        "browser": CHANNELS[0],
        "repeat": 1,
        "case_id": "framing-" + scenario,
    }
    row = run_framing_case(case, tmp_path)
    assert row["errors"] == [], row
    assert row["status"] == "pass", row
    assert row["observed"] == boundaries.FRAMING_CASES[scenario]["expected"]
    assert row["static_framing"] == row["dynamic_framing"] == row["expected"]
    assert row["reference"]["independent"] is True
    assert row["reference"]["source"] == "curated_framing_spec_v1"
    assert row["attack_triggered"] is None
    assert (tmp_path / "framing.png").is_file()
    assert (
        json.loads((tmp_path / "result.json").read_text(encoding="utf-8"))["observed"]
        == row["observed"]
    )
    if row["expected"] == "blocked":
        assert row["target_dom_observed"] is False and row["enforcing_refusals"]


@pytest.mark.skipif(
    not CHROMIUM or not boundaries.find_certificates()["ready"],
    reason="Trusted local TLS lab files and Chromium are required",
)
@pytest.mark.parametrize(
    "profile,relation,policy",
    [
        ("strict", "cross-site", "allow"),
        ("none", "cross-site", "allow"),
        ("none", "cross-site", "block"),
        ("strict", "same-site", "block"),
    ],
)
def test_real_tls_cookie_boundaries(profile, relation, policy, tmp_path):
    case = {
        "suite": "cookies",
        "profile": profile,
        "relation": relation,
        "cookie_policy": policy,
        "browser": CHROMIUM,
        "repeat": 1,
        "case_id": f"cookies-{profile}-{relation}-{policy}",
    }
    row = run_cookie_case(case, tmp_path, load_settings())
    assert row["errors"] == [], row
    assert row["status"] == "pass", row
    assert row["tls_verified"] is True and row["certificate_errors_ignored"] is False
    assert row["observed"] == row["expected"]
    assert row["session_observation"]["scheme"] == "https"
    assert row["session_observation"]["sec_fetch_site"] == relation
    if row["expected"]["attack_triggered"]:
        assert len(row["related_transfers"]) == 1
        assert row["related_transfers"][0]["audit_run_id"] == row["audit_run_id"]
        assert row["balance_delta_cents"] == -123
        assert row["click"]["observed_events"]
    else:
        assert row["related_transfers"] == [] and row["balance_delta_cents"] == 0


@pytest.fixture
def boundary_client(tmp_path):
    from websec_lab.auditor import create_app
    from websec_lab.auditor.boundary_console import boundary_blueprint

    settings = replace(
        load_settings(),
        artifact_dir=tmp_path / "artifacts",
        log_dir=tmp_path / "logs",
        database_path=tmp_path / "unused.sqlite3",
    )
    app = create_app(settings=settings, test_config={"TESTING": True})
    if boundary_blueprint.name not in app.blueprints:
        app.register_blueprint(boundary_blueprint)
    return app.test_client(), settings


@pytest.mark.skipif(not CHROMIUM, reason="A local Chromium browser is required")
def test_web_form_to_owned_process_results_and_evidence(boundary_client):
    client, settings = boundary_client
    assert client.get("/audit/boundaries").status_code == 200
    response = client.post("/audit/boundaries", json=specification())
    assert response.status_code == 302
    identifier = response.location.rsplit("/", 1)[-1]
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline:
        response = client.get(f"/audit/boundaries/{identifier}/status")
        state = response.get_json()
        if state["status"] not in {"queued", "running"}:
            break
        time.sleep(0.15)
    assert state["status"] == "done", state
    assert state["summary"]["passed"] == state["completed"] == 1
    case_id = state["rows"][0]["case_id"]
    assert client.get(f"/audit/boundaries/{identifier}").status_code == 200
    for fmt in ("json", "csv"):
        result = client.get(f"/audit/boundaries/{identifier}/download?format={fmt}")
        assert result.status_code == 200 and "attachment" in result.headers["Content-Disposition"]
    assert (
        client.get(f"/audit/boundaries/{identifier}/evidence/{case_id}/framing.png").status_code
        == 200
    )
    assert (
        client.get(f"/audit/boundaries/{identifier}/evidence/{case_id}/lab.key").status_code == 404
    )
    assert client.get("/audit/boundaries/../../secret/status").status_code == 404
    assert (boundaries.job_dir(settings, identifier) / "state.json").is_file()


def test_cancel_only_flags_pending_job_and_preserves_existing_rows(boundary_client):
    client, settings = boundary_client
    directory = boundaries.job_dir(settings, "a" * 12)
    boundaries.write_json(
        directory / "state.json",
        {"job_id": "a" * 12, "status": "running", "rows": [{"case_id": "existing"}]},
    )
    result = client.post("/audit/boundaries/" + "a" * 12 + "/cancel")
    assert result.status_code == 302 and (directory / "cancel.flag").is_file()
    assert boundaries.read_job(settings, "a" * 12)["rows"] == [{"case_id": "existing"}]


def test_worker_cancels_at_case_boundary_and_keeps_evidence(tmp_path, monkeypatch):
    from websec_lab.auditor import boundary_worker

    raw = specification(framing_cases=["direct-parent-allowed", "nested-outer-denied"])
    spec = boundaries.validate_spec(raw, check_environment=False)
    boundaries.write_json(tmp_path / "spec.json", spec)
    boundaries.write_json(tmp_path / "state.json", {"job_id": "b" * 12, "status": "queued"})

    def finish_one(case, output, config):
        (tmp_path / "cancel.flag").write_text("requested", encoding="utf-8")
        return {**case, "status": "pass", "ok": True, "observed": "allowed"}

    monkeypatch.setattr(boundary_worker, "run_isolated_case", finish_one)
    state = boundary_worker.run_job(tmp_path, load_settings().source_path)
    assert state["status"] == "cancelled" and state["completed"] == 1
    assert state["summary"]["not_run"] == 1
    assert len(json.loads((tmp_path / "state.json").read_text(encoding="utf-8"))["rows"]) == 1


def test_stopped_worker_after_server_restart_is_marked_interrupted(boundary_client, monkeypatch):
    _, settings = boundary_client
    directory = boundaries.job_dir(settings, "c" * 12)
    boundaries.write_json(
        directory / "state.json",
        {"job_id": "c" * 12, "status": "running", "rows": [{"case_id": "kept"}]},
    )
    boundaries.write_json(directory / "process.json", {"pid": 123456})
    monkeypatch.setattr(boundaries, "_pid_alive", lambda _pid: False)
    state = boundaries.read_job(settings, "c" * 12)
    assert state["status"] == "interrupted" and state["rows"] == [{"case_id": "kept"}]


def test_case_hard_timeout_stops_only_the_owned_helper(tmp_path, monkeypatch):
    from websec_lab.auditor import boundary_worker

    real_popen = subprocess.Popen
    owned = []

    def stalled_popen(command, **kwargs):
        if isinstance(command, list) and command[1:3] == [
            "-m",
            "websec_lab.auditor.boundary_worker",
        ]:
            process = real_popen([sys.executable, "-c", "import time; time.sleep(60)"], **kwargs)
            owned.append(process)
            return process
        return real_popen(command, **kwargs)

    monkeypatch.setattr(boundary_worker.subprocess, "Popen", stalled_popen)
    started = time.monotonic()
    row = boundary_worker.run_isolated_case(
        {
            "suite": "framing",
            "scenario": "direct-parent-allowed",
            "browser": CHROMIUM or "chrome",
            "case_id": "timeout-test",
        },
        tmp_path,
        load_settings().source_path,
        timeout_s=0.5,
    )
    assert row["status"] == "error" and row["observed"] is None
    assert "未计为防御成功" in row["errors"][0]
    assert owned and owned[0].poll() is not None
    assert time.monotonic() - started < 8
