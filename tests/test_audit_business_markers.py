"""Business attribution stays linked across page and confirmation requests."""

import re
from dataclasses import replace
from urllib.parse import parse_qs, urlsplit

from flask_migrate import upgrade
from sqlalchemy import select, text

from websec_lab.config import load_settings, repository_root
from websec_lab.extensions import db
from websec_lab.victim import create_app
from websec_lab.victim.models import AuthorizationGrant, Transfer


def test_transfer_form_preserves_run_marker(victim_app, victim_client, login):
    login()
    marker = "b" * 32
    page = victim_client.get(f"/lab/quick-transfer?lab_run={marker}")
    assert f'name="audit_run_id" value="{marker}"' in page.get_data(as_text=True)
    response = victim_client.post("/lab/quick-transfer", data={"audit_run_id": marker})
    assert response.status_code == 200
    with victim_app.app_context():
        transfer = db.session.scalar(select(Transfer))
        assert transfer.audit_run_id == marker
    state = victim_client.get(
        "/api/test/state/alice", headers={"X-Websec-Test-Token": "test-token"}
    ).get_json()
    assert state["transfers"][0]["audit_run_id"] == marker


def test_invalid_marker_is_not_recorded(victim_app, victim_client, login):
    login()
    victim_client.post("/lab/quick-transfer", data={"audit_run_id": "invalid"})
    with victim_app.app_context():
        assert db.session.scalar(select(Transfer)).audit_run_id is None


def test_grant_form_preserves_run_marker(victim_app, victim_client, login):
    login()
    marker = "c" * 32
    html = victim_client.get(f"/lab/quick-grant?lab_run={marker}").get_data(as_text=True)
    assert f'name="audit_run_id" value="{marker}"' in html
    victim_client.post("/lab/quick-grant", data={"audit_run_id": marker})
    with victim_app.app_context():
        assert db.session.scalar(select(AuthorizationGrant)).audit_run_id == marker


def test_confirmation_link_preserves_marker(victim_factory):
    app = victim_factory("confirm-reconfirm")
    client = app.test_client()
    client.post("/login", data={"username": "alice", "password": "alice-lab"})
    marker = "d" * 32
    for action in ("quick-transfer", "quick-grant"):
        html = client.get(f"/lab/{action}?lab_run={marker}").get_data(as_text=True)
        link = re.search(r'href="([^"]+)">进入确认', html).group(1)
        assert f"lab_run={marker}" in link


def test_reauthentication_preserves_post_only_marker(victim_factory):
    app = victim_factory("reauth")
    client = app.test_client()
    client.post("/login", data={"username": "alice", "password": "alice-lab"})
    with client.session_transaction() as session:
        session["victim_auth_at"] = 0
    marker = "e" * 32
    gated = client.post("/lab/quick-transfer", data={"audit_run_id": marker})
    next_target = parse_qs(urlsplit(gated.headers["Location"]).query)["next"][0]
    assert f"lab_run={marker}" in next_target
    reauthenticated = client.post(
        "/lab/reauth", data={"password": "alice-lab", "next": next_target}
    )
    html = client.get(reauthenticated.headers["Location"]).get_data(as_text=True)
    assert f'name="audit_run_id" value="{marker}"' in html


def test_migration_preserves_existing_rows_and_is_repeatable(tmp_path):
    settings = replace(load_settings(), database_path=tmp_path / "legacy.sqlite3")
    app = create_app(settings=settings)
    migrations = str(repository_root() / "migrations")
    with app.app_context():
        upgrade(directory=migrations, revision="0002_confirm_tokens")
        db.session.execute(
            text(
                "INSERT INTO users (id, username, email, password_hash, created_at) "
                "VALUES (1, 'legacy', 'legacy@example.test', 'x', CURRENT_TIMESTAMP)"
            )
        )
        db.session.execute(
            text(
                "INSERT INTO transfers "
                "(sender_id, recipient_id, amount_cents, note, status, created_at) "
                "VALUES (1, 1, 1, 'legacy-row', 'completed', CURRENT_TIMESTAMP)"
            )
        )
        db.session.commit()
        upgrade(directory=migrations)
        upgrade(directory=migrations)
        row = db.session.execute(text("SELECT note, audit_run_id FROM transfers")).one()
        assert tuple(row) == ("legacy-row", None)
        assert db.session.execute(text("SELECT username FROM users")).scalar_one() == "legacy"
        db.session.remove()
        db.engine.dispose()
