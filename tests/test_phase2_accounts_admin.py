"""
tests/test_phase2_accounts_admin.py
-----------------------------------
Tests for Phase 2:
  - Admin user management (add, deactivate, reactivate, role change)
  - Server-side enforcement (members get 403 on admin endpoints)
  - Last active admin cannot be deactivated or demoted
  - Sender picker (working Gmail only, warning when broken, stored in app_settings)
  - Persistent site overrides in DB (not memory)
  - Audit logs for site add/delete, check start, override, report send, user/sender changes
  - Alembic migration 0003 creates new tables
"""

import os
import subprocess
import sys
import uuid
from unittest.mock import patch

import pytest
import sqlalchemy as sa
from fastapi.testclient import TestClient

import config
import db
import mailer
from auth import create_session_token


REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _make_user(email: str, role: str = "member", is_active: bool = True, name: str = "User") -> dict:
    session = db.Session()
    try:
        row = session.query(db.User).filter(db.User.email == email).first()
        if row is None:
            row = db.User(email=email, name=name, role=role, is_active=is_active)
            session.add(row)
        else:
            row.name = name
            row.role = role
            row.is_active = is_active
        session.commit()
        session.refresh(row)
        return db._user_to_dict(row)
    finally:
        session.close()


def _client_for(user: dict) -> TestClient:
    from app import app
    tc = TestClient(app, raise_server_exceptions=False)
    tc.cookies.set(config.SESSION_COOKIE_NAME, create_session_token(user["id"]))
    return tc


def test_member_blocked_from_all_admin_endpoints():
    member = _make_user(f"p2_mem_{uuid.uuid4().hex[:6]}@example.com", role="member")
    tc = _client_for(member)

    assert tc.get("/api/admin/users").status_code == 403
    assert tc.post("/api/admin/users", json={"email": "x@example.com", "role": "member"}).status_code == 403
    assert tc.patch(f"/api/admin/users/{member['id']}", json={"role": "admin"}).status_code == 403
    assert tc.get("/api/admin/sender").status_code == 403
    assert tc.put("/api/admin/sender", json={"user_id": None}).status_code == 403
    assert tc.get("/api/admin/audit").status_code == 403


def test_admin_user_lifecycle_and_last_admin_protection():
    # Ensure we know every active admin and can test the last-admin guard cleanly
    admin_email = f"p2_admin_{uuid.uuid4().hex[:6]}@example.com"
    admin = _make_user(admin_email, role="admin", name="Primary Admin")
    tc = _client_for(admin)

    # Add a member
    new_email = f"p2_new_{uuid.uuid4().hex[:6]}@example.com"
    res = tc.post("/api/admin/users", json={"email": new_email, "name": "New Member", "role": "member"})
    assert res.status_code == 200
    new_user = res.json()["user"]
    assert new_user["email"] == new_email
    assert new_user["role"] == "member"
    assert new_user["is_active"] is True

    # Duplicate rejected
    dup = tc.post("/api/admin/users", json={"email": new_email, "role": "member"})
    assert dup.status_code == 400

    # Invalid role rejected
    bad = tc.post("/api/admin/users", json={"email": f"bad_{uuid.uuid4().hex[:6]}@example.com", "role": "owner"})
    assert bad.status_code == 400

    # Promote to admin
    prom = tc.patch(f"/api/admin/users/{new_user['id']}", json={"role": "admin"})
    assert prom.status_code == 200
    assert prom.json()["user"]["role"] == "admin"

    # Deactivate and reactivate the new user
    deact = tc.patch(f"/api/admin/users/{new_user['id']}", json={"is_active": False})
    assert deact.status_code == 200
    assert deact.json()["user"]["is_active"] is False

    react = tc.patch(f"/api/admin/users/{new_user['id']}", json={"is_active": True})
    assert react.status_code == 200
    assert react.json()["user"]["is_active"] is True

    # Temporarily make `admin` the ONLY active admin to verify last-admin protection
    session = db.Session()
    other_admin_ids = []
    try:
        for row in session.query(db.User).filter(db.User.role == "admin", db.User.is_active == True).all():
            if row.id != admin["id"]:
                other_admin_ids.append(row.id)
                row.is_active = False
        session.commit()
    finally:
        session.close()

    try:
        res_demote = tc.patch(f"/api/admin/users/{admin['id']}", json={"role": "member"})
        assert res_demote.status_code == 400
        assert "last active admin" in res_demote.json()["detail"].lower()

        res_deact = tc.patch(f"/api/admin/users/{admin['id']}", json={"is_active": False})
        assert res_deact.status_code == 400
        assert "last active admin" in res_deact.json()["detail"].lower()
    finally:
        session = db.Session()
        try:
            for uid in other_admin_ids:
                row = session.query(db.User).filter(db.User.id == uid).first()
                if row:
                    row.is_active = True
            session.commit()
        finally:
            session.close()


def test_sender_picker_requires_working_gmail_and_warns_when_broken():
    admin = _make_user(f"p2_sender_admin_{uuid.uuid4().hex[:6]}@example.com", role="admin")
    no_gmail = _make_user(f"p2_nogmail_{uuid.uuid4().hex[:6]}@example.com", role="member")
    with_gmail = _make_user(f"p2_gmail_{uuid.uuid4().hex[:6]}@example.com", role="member")

    tc = _client_for(admin)

    # User without Gmail permission is rejected
    bad = tc.put("/api/admin/sender", json={"user_id": no_gmail["id"]})
    assert bad.status_code == 400

    # Grant Gmail token with refresh token
    db.save_oauth_tokens(
        user_id=with_gmail["id"],
        access_token="valid_access",
        refresh_token_plaintext="valid_refresh",
        expires_in=3600,
        scopes="openid email https://www.googleapis.com/auth/gmail.send",
        gmail_granted=True,
    )

    ok = tc.put("/api/admin/sender", json={"user_id": with_gmail["id"]})
    assert ok.status_code == 200
    data = ok.json()
    assert data["sender_user_id"] == with_gmail["id"]
    assert data["warning"] is None

    # mailer resolves to the configured sender user
    resolved = mailer.get_valid_access_token(user_id=None)
    assert resolved == ("valid_access", with_gmail["email"])

    # Revoke Gmail token -> warning appears immediately
    db.revoke_oauth_tokens(with_gmail["id"])
    status = tc.get("/api/admin/sender").json()
    assert status["warning"] is not None
    assert "gmail" in status["warning"].lower()

    # /api/status surfaces warning to admin
    app_status = tc.get("/api/status").json()
    assert app_status["sender_warning"] is not None

    # Reset sender setting
    tc.put("/api/admin/sender", json={"user_id": None})


def test_overrides_persisted_in_database():
    import app as app_mod

    user = _make_user(f"p2_ov_{uuid.uuid4().hex[:6]}@example.com", role="member")
    tc = _client_for(user)
    url = f"https://override-db-{uuid.uuid4().hex[:8]}.example.com"

    # Apply override via API
    res = tc.post(
        "/api/override",
        json={
            "url": url,
            "override_threat": "Verified safe in DB",
            "is_up": True,
            "is_bot_defender": True,
        },
    )
    assert res.status_code == 200

    # Confirm stored in database table and applied by _format_results
    overrides = db.get_all_overrides()
    assert url in overrides
    assert overrides[url]["override_threat"] == "Verified safe in DB"
    assert overrides[url]["updated_by_user_id"] == user["id"]

    formatted = app_mod._format_results([{"site_name": "OV Site", "url": url, "is_up": False}])
    assert formatted[0]["override_threat"] == "Verified safe in DB"
    assert formatted[0]["is_up"] is True
    assert formatted[0]["is_bot_defender"] is True

    # Reset clears the DB override
    res_clear = tc.post(
        "/api/override",
        json={"url": url, "override_threat": None, "is_up": None, "is_bot_defender": None},
    )
    assert res_clear.status_code == 200
    assert url not in db.get_all_overrides()


def test_audit_logs_record_user_actions():
    admin = _make_user(f"p2_aud_admin_{uuid.uuid4().hex[:6]}@example.com", role="admin")
    member = _make_user(f"p2_aud_mem_{uuid.uuid4().hex[:6]}@example.com", role="member")
    admin_tc = _client_for(admin)
    member_tc = _client_for(member)

    unique_url = f"https://audit-{uuid.uuid4().hex[:8]}.example.com"
    with patch("app._run_combined_worker"):
        add_res = admin_tc.post("/api/sites", json={"name": "Audit Site", "url": unique_url})
        assert add_res.status_code == 200
        site_id = add_res.json()["site"]["id"]

        member_tc.post("/api/run-check")
    member_tc.post("/api/override", json={"url": unique_url, "override_threat": "Checked", "is_up": True})
    with patch("mailer.send_email"):
        member_tc.post("/api/send-email", json={"report_type": "Daily"})
    admin_tc.delete(f"/api/sites/{site_id}")

    logs = admin_tc.get("/api/admin/audit?limit=50").json()["logs"]
    actions_by_user = {(l["action"], l["user_email"]) for l in logs}

    assert ("site_added", admin["email"]) in actions_by_user
    assert ("site_deleted", admin["email"]) in actions_by_user
    assert ("override_applied", member["email"]) in actions_by_user
    assert ("report_sent", member["email"]) in actions_by_user


def test_admin_section_hidden_from_member():
    admin = _make_user(f"p2_ui_admin_{uuid.uuid4().hex[:6]}@example.com", role="admin")
    member = _make_user(f"p2_ui_mem_{uuid.uuid4().hex[:6]}@example.com", role="member")

    assert 'id="adminSection"' in _client_for(admin).get("/").text
    assert 'id="adminSection"' not in _client_for(member).get("/").text


def test_sqlite_migration_0003_creates_phase2_tables(tmp_path):
    sqlite_path = tmp_path / "phase2_mig.db"
    env = os.environ.copy()
    env["DATABASE_URL"] = f"sqlite:///{sqlite_path}"
    env["ADMIN_EMAIL"] = "admin@phase2mig.example.com"
    env.pop("SKIP_DB_CREATE_ALL", None)

    res = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
    )
    assert res.returncode == 0, f"alembic failed:\n{res.stderr}"

    engine = sa.create_engine(f"sqlite:///{sqlite_path}")
    tables = set(sa.inspect(engine).get_table_names())
    assert {"app_settings", "site_overrides", "audit_logs"}.issubset(tables)
    engine.dispose()
