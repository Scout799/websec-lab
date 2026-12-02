"""Read-only defense candidate previews and exports for experiment batches."""

from __future__ import annotations

import io
import json
import re

from flask import Blueprint, abort, current_app, render_template, send_file

from websec_lab.auditor.batch import get_manager
from websec_lab.auditor.remediation import build_defense_plan

remediation_blueprint = Blueprint("audit_remediation", __name__)


def _plan(batch_id):
    if not re.fullmatch(r"[a-f0-9]{12}", batch_id):
        abort(404)
    settings = current_app.config["LAB_SETTINGS"]
    record = get_manager(settings).get(batch_id)
    if record is None:
        abort(404)
    return build_defense_plan(record, settings)


@remediation_blueprint.get("/audit/experiments/<batch_id>/defense-plan")
def defense_plan(batch_id):
    return render_template("auditor/defense_plan.html", plan=_plan(batch_id))


@remediation_blueprint.get("/audit/experiments/<batch_id>/defense-plan.json")
def defense_plan_download(batch_id):
    content = json.dumps(_plan(batch_id), ensure_ascii=False, indent=2).encode("utf-8")
    return send_file(
        io.BytesIO(content),
        mimetype="application/json",
        as_attachment=True,
        download_name=f"defense-plan-{batch_id}.json",
    )
