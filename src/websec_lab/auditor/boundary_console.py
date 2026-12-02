"""Web routes for isolated framing and authenticated HTTPS cookie boundaries."""

from __future__ import annotations

import json
from io import BytesIO

from flask import (
    Blueprint,
    abort,
    current_app,
    redirect,
    render_template,
    request,
    send_file,
    url_for,
)

from websec_lab.auditor import boundaries

boundary_blueprint = Blueprint("audit_boundaries", __name__)


def _settings():
    return current_app.config["LAB_SETTINGS"]


def _state(identifier):
    try:
        return boundaries.read_job(_settings(), identifier)
    except (OSError, ValueError, KeyError):
        abort(404)


def _render(*, job=None, error=None):
    return render_template(
        "auditor/boundaries.html",
        job=job,
        error=error,
        preflight=boundaries.preflight(),
        recent=boundaries.recent_jobs(_settings()),
    )


@boundary_blueprint.get("/audit/boundaries")
def boundary_home():
    return _render()


@boundary_blueprint.post("/audit/boundaries")
def boundary_submit():
    try:
        if request.is_json:
            raw = request.get_json()
            if not isinstance(raw, dict):
                raise ValueError("实验参数格式不正确。")
        else:
            raw = {
                "suite": request.form.get("suite", "framing"),
                "browsers": request.form.getlist("browsers"),
                "framing_cases": request.form.getlist("framing_cases"),
                "cookie_profiles": request.form.getlist("cookie_profiles"),
                "relations": request.form.getlist("relations"),
                "cookie_policies": request.form.getlist("cookie_policies"),
                "repeats": int(request.form.get("repeats", "1")),
            }
        identifier = boundaries.submit_job(_settings(), raw)
    except ValueError as exc:
        return _render(error=str(exc)), 400
    return redirect(url_for("audit_boundaries.boundary_job", identifier=identifier))


@boundary_blueprint.get("/audit/boundaries/<identifier>")
def boundary_job(identifier):
    return _render(job=_state(identifier))


@boundary_blueprint.get("/audit/boundaries/<identifier>/status")
def boundary_status(identifier):
    return _state(identifier)


@boundary_blueprint.post("/audit/boundaries/<identifier>/cancel")
def boundary_cancel(identifier):
    _state(identifier)
    boundaries.cancel_job(_settings(), identifier)
    return redirect(url_for("audit_boundaries.boundary_job", identifier=identifier))


@boundary_blueprint.get("/audit/boundaries/<identifier>/download")
def boundary_download(identifier):
    state = _state(identifier)
    fmt = request.args.get("format", "json")
    if fmt == "json":
        content, mimetype = json.dumps(state, ensure_ascii=False, indent=2), "application/json"
    elif fmt == "csv":
        content, mimetype = "\ufeff" + boundaries.csv_results(state), "text/csv"
    else:
        abort(404)
    return send_file(
        BytesIO(content.encode("utf-8")),
        mimetype=mimetype,
        as_attachment=True,
        download_name=f"boundary-{identifier}.{fmt}",
    )


@boundary_blueprint.get("/audit/boundaries/<identifier>/evidence/<case_id>/<name>")
def boundary_evidence(identifier, case_id, name):
    state = _state(identifier)
    if not boundaries.CASE_PATTERN.fullmatch(case_id) or name not in boundaries.EVIDENCE_NAMES:
        abort(404)
    if not any(row.get("case_id") == case_id for row in state.get("rows", [])):
        abort(404)
    root = boundaries.job_dir(_settings(), identifier).resolve()
    path = (root / "evidence" / case_id / name).resolve()
    if not path.is_relative_to(root) or not path.is_file():
        abort(404)
    return send_file(path, mimetype="image/png" if name.endswith(".png") else "application/json")
