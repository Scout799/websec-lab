"""HTTP routes for isolated experiment batches and their bounded artifacts."""

from __future__ import annotations

import io
import json
import re
from pathlib import Path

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

from websec_lab.auditor.batch import (
    MAX_CASES,
    SCENARIOS,
    SOURCES,
    VIEWPORTS,
    BatchSpec,
    browser_choices,
    export_csv,
    export_markdown,
    get_manager,
    profile_choices,
)

batch_blueprint = Blueprint("audit_batches", __name__)
_ID = re.compile(r"^[a-f0-9]{12}$")
_CASE = re.compile(r"^c[0-9]{4}$")


def _manager():
    return get_manager(current_app.config["LAB_SETTINGS"])


def _record(batch_id: str) -> dict:
    if not _ID.fullmatch(batch_id):
        abort(404)
    record = _manager().get(batch_id)
    if record is None:
        abort(404)
    return record


def _values(name: str) -> tuple[str, ...]:
    return tuple(
        dict.fromkeys(value.strip() for value in request.form.getlist(name) if value.strip())
    )


def _render(record: dict | None = None, error: str | None = None):
    return render_template(
        "auditor/batch.html",
        batch=record,
        error=error,
        profiles=profile_choices(),
        browsers=browser_choices(),
        scenarios=SCENARIOS,
        sources=SOURCES,
        viewports=VIEWPORTS,
        max_cases=MAX_CASES,
        recent_batches=_manager().recent(),
    )


@batch_blueprint.get("/audit/experiments")
def batch_home():
    return _render()


@batch_blueprint.post("/audit/experiments")
def batch_submit():
    try:
        spec = BatchSpec(
            profiles=_values("profiles"),
            scenarios=_values("scenarios"),
            browsers=_values("browsers"),
            viewports=_values("viewports"),
            repeats=int(request.form.get("repeats", "1")),
            include_legit=request.form.get("include_legit") == "on",
            include_normal=request.form.get("include_normal") == "on",
            trace=request.form.get("trace") == "on",
            sources=_values("sources") if request.form.get("source_selection") else ("attacker",),
        )
        batch_id = _manager().submit(spec)
    except ValueError as exc:
        return _render(error=str(exc)), 400
    return redirect(url_for("audit_batches.batch_view", batch_id=batch_id))


@batch_blueprint.get("/audit/experiments/<batch_id>")
def batch_view(batch_id: str):
    return _render(_record(batch_id))


@batch_blueprint.get("/audit/experiments/<batch_id>/status")
def batch_status(batch_id: str):
    response = current_app.json.response(_record(batch_id))
    response.headers["Cache-Control"] = "no-store"
    return response


@batch_blueprint.post("/audit/experiments/<batch_id>/cancel")
def batch_cancel(batch_id: str):
    _record(batch_id)
    _manager().cancel(batch_id)
    return redirect(url_for("audit_batches.batch_view", batch_id=batch_id))


@batch_blueprint.get("/audit/experiments/<batch_id>/download/<fmt>")
def batch_download(batch_id: str, fmt: str):
    record = _record(batch_id)
    if fmt == "json":
        # Internal dedup representation is not part of the public experiment data.
        record.pop("fingerprint", None)
        content, mimetype = json.dumps(record, ensure_ascii=False, indent=2), "application/json"
    elif fmt == "csv":
        content, mimetype = export_csv(record), "text/csv"
    elif fmt == "md":
        content, mimetype = export_markdown(record), "text/markdown"
    else:
        abort(404)
    return send_file(
        io.BytesIO(content.encode("utf-8")),
        mimetype=mimetype,
        as_attachment=True,
        download_name=f"batch-{batch_id}.{fmt}",
    )


def _case_path(batch_id: str, case_id: str, name: str) -> Path:
    record = _record(batch_id)
    if not _CASE.fullmatch(case_id):
        abort(404)
    row = next((row for row in record["rows"] if row["case_id"] == case_id), None)
    if row is None or not row.get("report_ready"):
        abort(404)
    folder = (_manager().root / batch_id / case_id / "report").resolve()
    path = folder / name
    if not path.is_file() or not path.resolve().is_relative_to(_manager().root.resolve()):
        abort(404)
    return path


@batch_blueprint.get("/audit/experiments/<batch_id>/case/<case_id>")
def batch_case(batch_id: str, case_id: str):
    return send_file(_case_path(batch_id, case_id, "report.html"), mimetype="text/html")


@batch_blueprint.get("/audit/experiments/<batch_id>/case/<case_id>/<fmt>")
def batch_case_download(batch_id: str, case_id: str, fmt: str):
    if fmt not in {"html", "json", "md"}:
        abort(404)
    path = _case_path(batch_id, case_id, f"report.{fmt}")
    mimetype = {"html": "text/html", "json": "application/json", "md": "text/markdown"}[fmt]
    return send_file(
        path, mimetype=mimetype, as_attachment=True, download_name=f"{batch_id}-{case_id}.{fmt}"
    )
