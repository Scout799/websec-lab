"""Auditor application factory (M6: static analysis, M7: probe harness)."""

from __future__ import annotations

from flask import Flask

from websec_lab.auditor.audit_console import console_blueprint
from websec_lab.auditor.batch_console import batch_blueprint
from websec_lab.auditor.boundary_console import boundary_blueprint
from websec_lab.auditor.defense_console import defense_blueprint
from websec_lab.auditor.dynamic.probe_routes import probe_blueprint
from websec_lab.auditor.remediation_console import remediation_blueprint
from websec_lab.auditor.routes import analyzer_blueprint
from websec_lab.config import LabSettings
from websec_lab.web import create_service_app


def create_app(
    settings: LabSettings | None = None,
    test_config: dict[str, object] | None = None,
) -> Flask:
    """Create the auditor service: shared shell + analyzer API + probe harness."""

    resolved = settings  # keep None so create_service_app applies its default
    app = create_service_app("auditor", settings=resolved)
    # Every route reads this single snapshot instead of calling load_settings()
    # again, so custom ports / HTTPS origins given to the factory are honored
    # everywhere (round-1 plan §2).
    from websec_lab.config import load_settings

    app.config["LAB_SETTINGS"] = resolved or load_settings()
    if test_config:
        app.config.update(test_config)
    app.register_blueprint(analyzer_blueprint)
    app.register_blueprint(probe_blueprint)
    app.register_blueprint(console_blueprint)
    app.register_blueprint(batch_blueprint)
    app.register_blueprint(boundary_blueprint)
    app.register_blueprint(defense_blueprint)
    app.register_blueprint(remediation_blueprint)
    return app
