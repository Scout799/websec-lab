"""Local, explicit two-window timing experiment with a validated lab target."""

from urllib.parse import parse_qs, urlsplit

from flask import Blueprint, abort, current_app, render_template, request

from websec_lab.victim.telemetry import RUN_PATTERN

window_blueprint = Blueprint("window_lab", __name__)


@window_blueprint.get("/window-lab")
def window_lab():
    run = request.args.get("lab_run", "")
    if not current_app.config.get("LAB_LOCAL_ONLY"):
        abort(404)
    if run and not RUN_PATTERN.fullmatch(run):
        abort(400)
    origin = current_app.config["ATTACKER_VICTIM_ORIGINS"][0]
    target = request.args.get("target") or f"{origin}/lab/quick-transfer?lab_run={run}"
    parts = urlsplit(target)
    target_origin = f"{parts.scheme}://{parts.netloc}".rstrip("/")
    allowed = {item.rstrip("/") for item in current_app.config["ATTACKER_VICTIM_ORIGINS"]}
    if (
        parts.username is not None
        or parts.password is not None
        or target_origin not in allowed
        or parts.path != "/lab/quick-transfer"
        or parts.fragment
    ):
        abort(400, description="window target must be the configured local quick-transfer page")
    marker = parse_qs(parts.query).get("lab_run", [""])[0]
    if marker and not RUN_PATTERN.fullmatch(marker):
        abort(400)
    if run and marker != run:
        abort(400)
    return render_template("attacker/window_lab.html", target=target)


@window_blueprint.get("/window-decoy")
def window_decoy():
    if not current_app.config.get("LAB_LOCAL_ONLY"):
        abort(404)
    return render_template("attacker/window_decoy.html")
