"""Verify the workbench's actual readback, isolated jobs and bounded evidence."""

import json
import threading
from dataclasses import replace
from types import SimpleNamespace

import pytest
from requests import Response
from werkzeug.serving import make_server

from websec_lab.auditor import create_app
from websec_lab.auditor import defense_console as console
from websec_lab.config import load_settings


@pytest.fixture
def app(tmp_path, monkeypatch):
    settings = replace(load_settings(), artifact_dir=tmp_path / "artifacts")
    monkeypatch.setattr(
        console, "browser_choices", lambda: [{"channel": "msedge", "name": "Microsoft Edge"}]
    )
    return create_app(
        settings=settings, test_config={"TESTING": True, "TEST_API_TOKEN": "test-token"}
    )


def response(payload=None, *, headers=None, status=200, url="http://127.0.0.1:5100/login"):
    result = Response()
    result.status_code = status
    result.url = url
    result.headers.update(headers or {})
    result._content = json.dumps(payload or {}).encode()
    return result


def mock_bank(monkeypatch, *, profiles=("xfo-deny", "xfo-deny"), headers=None):
    names = iter(profiles)
    calls = []

    def get(url, **kwargs):
        calls.append((url, kwargs))
        if url.endswith("/api/test/defense"):
            return response({"profile": next(names)})
        assert url.endswith("/login")
        assert "headers" not in kwargs
        return response(headers=headers or {"X-Frame-Options": "DENY"}, url=url)

    monkeypatch.setattr(console, "local_get", get)
    return calls


def test_home_lists_all_five_profiles_without_changing_bank(app, monkeypatch):
    monkeypatch.setattr(
        console, "local_get", lambda *a, **k: pytest.fail("GET page must not contact/mutate bank")
    )
    monkeypatch.setattr(
        console, "render_template", lambda name, **context: {"template": name, **context}
    )
    result = app.test_client().get("/defense").get_json()
    assert result["template"] == "auditor/defense_console.html"
    assert {item["name"] for item in result["profiles"]} == {
        "none",
        "xfo-deny",
        "csp-partner-allowlist",
        "confirm-reconfirm",
        "coop-same-origin",
    }
    assert result["origins"]["partner"].endswith(":5300")


def test_missing_saved_batch_still_opens_workbench_for_client_recovery(app, monkeypatch):
    monkeypatch.setattr(
        console, "render_template", lambda name, **context: {"template": name, **context}
    )
    monkeypatch.setattr(console, "_manager", lambda: pytest.fail("Page must not load a batch"))
    client = app.test_client()
    response = client.get("/defense?batch=aaaaaaaaaaaa")
    assert response.status_code == 200
    assert response.get_json()["initial_batch_id"] == "aaaaaaaaaaaa"
    assert client.get("/defense?batch=invalid").status_code == 404


def test_state_uses_actual_headers_and_never_exposes_credentials(app, monkeypatch):
    calls = mock_bank(
        monkeypatch,
        headers={
            "X-Frame-Options": "SAMEORIGIN",
            "Set-Cookie": "session=secret; HttpOnly",
            "Server": "private",
        },
    )
    reply = app.test_client().get("/defense/state")
    state = reply.get_json()
    assert reply.status_code == 200
    assert reply.headers["Cache-Control"] == "no-store"
    assert state["profile"] == "xfo-deny"
    assert state["headers"]["X-Frame-Options"] == "SAMEORIGIN"
    assert state["headers"]["Content-Security-Policy"] is None
    assert state["snapshot_stable"] is True
    assert all(item["allowed"] is False for item in state["policy_preview"])
    assert len(calls) == 3
    assert calls[0][1]["headers"] == {"X-Websec-Test-Token": "test-token"}
    assert "test-token" not in reply.text
    assert "session=secret" not in reply.text
    assert "Set-Cookie" not in state["headers"]


def test_raced_profile_does_not_publish_consistent_policy_claim(app, monkeypatch):
    mock_bank(monkeypatch, profiles=("none", "xfo-deny"))
    state = app.test_client().get("/defense/state").get_json()
    assert state["snapshot_stable"] is False
    assert state["profile"] == "xfo-deny"
    assert all(item["allowed"] is None for item in state["policy_preview"])


def test_offline_bank_returns_unavailable_instead_of_fake_none(app, monkeypatch):
    monkeypatch.setattr(
        console, "local_get", lambda *a, **k: (_ for _ in ()).throw(ConnectionError("secret"))
    )
    result = app.test_client().get("/defense/state")
    assert result.status_code == 503
    assert result.get_json()["ok"] is False
    assert "profile" not in result.get_json()
    assert "secret" not in result.text


def test_apply_requires_explicit_post_and_reads_back_actual_result(app, monkeypatch):
    applied = []
    monkeypatch.setattr(console, "_apply_defense", lambda name: applied.append(name))
    mock_bank(monkeypatch)
    client = app.test_client()
    assert client.get("/defense/apply").status_code == 405
    assert not applied
    result = client.post("/defense/apply", json={"profile": "xfo-deny"})
    assert result.status_code == 200
    assert applied == ["xfo-deny"]
    assert result.get_json()["applied"] is True
    assert result.get_json()["headers"]["X-Frame-Options"] == "DENY"


@pytest.mark.parametrize("value", [{"profile": "missing"}, {"profile": ["none"]}, [], None])
def test_bad_apply_never_mutates_bank(app, monkeypatch, value):
    monkeypatch.setattr(
        console, "_apply_defense", lambda *a: pytest.fail("invalid input mutated bank")
    )
    assert app.test_client().post("/defense/apply", json=value).status_code == 400


def test_apply_reports_failed_readback_and_concurrent_change(app, monkeypatch):
    monkeypatch.setattr(console, "_apply_defense", lambda name: None)
    mock_bank(monkeypatch, profiles=("none", "none"))
    reply = app.test_client().post("/defense/apply", json={"profile": "xfo-deny"})
    assert reply.status_code == 409
    assert reply.get_json()["ok"] is False
    assert "applied" not in reply.get_json()
    monkeypatch.setattr(console, "_state", lambda: (_ for _ in ()).throw(ConnectionError()))
    assert app.test_client().post("/defense/apply", data={"profile": "xfo-deny"}).status_code == 503


@pytest.mark.parametrize(
    "profile,scenario,total",
    [
        ("none", "overlay", 3),
        ("xfo-deny", "overlay", 6),
        ("csp-partner-allowlist", "overlay", 6),
        ("confirm-reconfirm", "overlay", 6),
        ("coop-same-origin", "window", 6),
    ],
)
def test_verification_submits_isolated_before_after_with_controls(
    app, monkeypatch, profile, scenario, total
):
    submitted = []
    manager = SimpleNamespace(submit=lambda spec: submitted.append(spec) or "123456abcdef")
    monkeypatch.setattr(console, "get_manager", lambda settings: manager)
    monkeypatch.setattr(
        console, "_apply_defense", lambda *a: pytest.fail("verification changed live bank")
    )
    reply = app.test_client().post("/defense/verify", json={"profile": profile})
    assert reply.status_code == 202
    assert reply.get_json()["total"] == total
    assert reply.get_json()["isolated"] is True
    spec = submitted[0]
    assert spec.profiles == tuple(dict.fromkeys(("none", profile)))
    assert spec.scenarios == (scenario,)
    assert spec.browsers == ("msedge",)
    assert spec.viewports == ("desktop",)
    assert spec.sources == ("attacker",)
    assert spec.include_legit and spec.include_normal and spec.repeats == 1
    assert spec.trace is False


def test_invalid_or_missing_browser_is_visible_error(app, monkeypatch):
    monkeypatch.setattr(
        console, "get_manager", lambda settings: pytest.fail("invalid job submitted")
    )
    client = app.test_client()
    assert (
        client.post("/defense/verify", json={"profile": "none", "browser": "missing"}).status_code
        == 400
    )
    monkeypatch.setattr(console, "browser_choices", lambda: [])
    assert client.post("/defense/verify", json={"profile": "none"}).status_code == 400


def test_worker_submission_failure_is_visible(app, monkeypatch):
    def fail(spec):
        raise OSError("private-path")

    monkeypatch.setattr(console, "get_manager", lambda settings: SimpleNamespace(submit=fail))
    reply = app.test_client().post("/defense/verify", json={"profile": "xfo-deny"})
    assert reply.status_code == 503
    assert "private-path" not in reply.text


@pytest.fixture
def persisted_case(app, monkeypatch, tmp_path):
    identifier = "123456abcdef"
    folder = tmp_path / "batches" / identifier / "c0001"
    image = folder / "evidence" / "nested-run" / "clickjacking_before.png"
    image.parent.mkdir(parents=True)
    image.write_bytes(b"test-image")
    report_file = folder / "report/report.json"
    report_file.parent.mkdir()
    report = {
        "evidence": {"clickjacking_before.png": str(image)},
        "dynamic": {
            "clickjacking": {
                "state_before": {"balance_cents": 100000, "transfers": []},
                "state_after": {
                    "balance_cents": 99000,
                    "transfers": [{"id": 1, "amount_cents": 1000}],
                },
                "business_delta": {
                    "balance_delta_cents": -1000,
                    "attribution_basis": "audit_run_id",
                    "audit_run_id": "owned-run",
                    "attributed_transfers": [
                        {"id": 1, "amount_cents": 1000, "audit_run_id": "owned-run"}
                    ],
                },
            }
        },
    }
    report_file.write_text(json.dumps(report), encoding="utf-8")
    record = {
        "batch_id": identifier,
        "status": "partial",
        "fingerprint": "internal",
        "spec": {"profiles": ["none", "xfo-deny"], "scenarios": ["overlay"]},
        "rows": [
            {
                "case_id": "c0001",
                "kind": "attack",
                "profile": "none",
                "report_ready": True,
                "status": "done",
                "business_triggered": True,
                "verification_valid": True,
            },
            {
                "case_id": "c0002",
                "kind": "legit",
                "profile": "xfo-deny",
                "report_ready": False,
                "status": "error",
                "business_triggered": None,
                "verification_valid": False,
                "errors": ["timeout"],
            },
        ],
    }
    manager = SimpleNamespace(
        root=tmp_path / "batches", get=lambda key: record if key == identifier else None
    )
    monkeypatch.setattr(console, "get_manager", lambda settings: manager)
    return SimpleNamespace(
        identifier=identifier,
        folder=folder,
        image=image,
        report_file=report_file,
        report=report,
        record=record,
    )


def test_poll_keeps_real_money_evidence_and_unknown_results(app, persisted_case):
    case = persisted_case
    reply = app.test_client().get(f"/defense/verification/{case.identifier}")
    assert reply.status_code == 200
    result = reply.get_json()
    assert "fingerprint" not in result
    first, failed = result["rows"]
    assert first["business_evidence"]["before_balance"] == "1000.00"
    assert first["business_evidence"]["after_balance"] == "990.00"
    assert first["business_evidence"]["delta_balance"] == "-10.00"
    assert first["business_evidence"]["marker"] == "owned-run"
    assert first["report_url"].endswith("/case/c0001")
    assert first["screenshots"][0]["url"].endswith("/c0001/clickjacking_before.png")
    assert failed["business_triggered"] is None
    assert failed["verification_valid"] is False and failed["errors"] == ["timeout"]
    assert failed["screenshots"] == []
    assert case.record["rows"][0].get("screenshots") is None


def test_one_missing_report_does_not_hide_other_case_status(app, persisted_case):
    persisted_case.report_file.write_text("{broken", encoding="utf-8")
    result = app.test_client().get(f"/defense/verification/{persisted_case.identifier}")
    assert result.status_code == 200
    assert result.get_json()["rows"][0]["evidence_error"]
    assert result.get_json()["rows"][1]["business_triggered"] is None


def test_only_report_referenced_images_within_own_case_can_be_read(app, persisted_case, tmp_path):
    case = persisted_case
    client = app.test_client()
    base = f"/defense/verification/{case.identifier}/evidence/c0001/"
    reply = client.get(base + "clickjacking_before.png")
    assert reply.status_code == 200 and reply.data == b"test-image"
    assert client.get(base + "report.json").status_code == 404
    assert client.get(base + "clickjacking_after.png").status_code == 404
    outside = tmp_path / "outside.png"
    outside.write_bytes(b"private-image")
    case.report["evidence"]["clickjacking_before.png"] = str(outside)
    case.report_file.write_text(json.dumps(case.report), encoding="utf-8")
    assert client.get(base + "clickjacking_before.png").status_code == 404
    assert "private-image" not in client.get(base + "clickjacking_before.png").text


@pytest.mark.parametrize(
    "path",
    [
        "/defense/verification/bad-id",
        "/defense/verification/aaaaaaaaaaaa",
        "/defense/verification/123456abcdef/evidence/c0002/clickjacking_before.png",
        "/defense/verification/123456abcdef/evidence/c9999/clickjacking_before.png",
    ],
)
def test_unknown_or_unready_results_are_not_exposed(app, persisted_case, path):
    assert app.test_client().get(path).status_code == 404


def test_real_ephemeral_bank_apply_and_response_header_readback(victim_factory, tmp_path):
    """Use real HTTP and the token-protected hot-swap endpoint, away from port5100."""
    victim = victim_factory("none")
    server = make_server("127.0.0.1", 0, victim, threaded=True)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        settings = load_settings()
        services = dict(settings.services)
        services["victim"] = replace(
            services["victim"],
            port=server.server_port,
            public_origin=f"http://127.0.0.1:{server.server_port}",
        )
        settings = replace(settings, services=services, artifact_dir=tmp_path / "actual-artifacts")
        client = create_app(
            settings, {"TESTING": True, "TEST_API_TOKEN": "test-token"}
        ).test_client()
        initial = client.get("/defense/state").get_json()
        assert initial["profile"] == "none" and initial["headers"]["X-Frame-Options"] is None
        denied = client.post("/defense/apply", json={"profile": "xfo-deny"})
        assert denied.status_code == 200, denied.text
        assert denied.get_json()["headers"]["X-Frame-Options"] == "DENY"
        allowed = client.post("/defense/apply", json={"profile": "csp-partner-allowlist"})
        assert allowed.status_code == 200, allowed.text
        state = allowed.get_json()
        assert "frame-ancestors" in state["headers"]["Content-Security-Policy"]
        assert state["snapshot_stable"] is True
        decisions = {item["role"]: item["allowed"] for item in state["policy_preview"]}
        assert decisions == {"attacker": False, "partner": True}
        assert victim.config["DEFENSE"].name == "csp-partner-allowlist"
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=5)
