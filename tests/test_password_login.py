"""
tests/test_password_login.py
----------------------------
Tests for email/password login and admin password resets:
  - Login page shows the email/password form
  - Correct password sets a session cookie and allows access
  - Wrong password, unknown email and inactive account are rejected
  - Admin can set a password for a user without one
  - Admin can reset any user's password (including their own)
  - A password reset invalidates all existing sessions for that user
  - Short passwords are rejected and non-admins cannot reset passwords
"""

import uuid

from fastapi.testclient import TestClient

import config
import db
from app import app


def _email(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:8]}@example.com"


def _make_user(prefix="pw", role="member", password=None):
    email = _email(prefix)
    return db.add_user(email, name="PW User", role=role, password=password)


def _client() -> TestClient:
    return TestClient(app, raise_server_exceptions=False)


def _login(client: TestClient, email: str, password: str):
    return client.post(
        "/login",
        data={"email": email, "password": password},
        follow_redirects=False,
    )


def _logged_in_client(email: str, password: str) -> TestClient:
    client = _client()
    res = _login(client, email, password)
    assert res.status_code == 303
    assert res.headers["location"] == "/"
    return client


# ---------------------------------------------------------------------------
# Login page and login endpoint
# ---------------------------------------------------------------------------


def test_login_page_has_email_password_form():
    res = _client().get("/login")
    assert res.status_code == 200
    html = res.text
    assert 'name="email"' in html
    assert 'type="password"' in html
    assert 'name="password"' in html
    assert "/auth/google" in html


def test_login_with_email_and_password_sets_cookie():
    email = _email("login_ok")
    db.add_user(email, name="Login OK", role="member", password="goodpass123")

    client = _client()
    res = _login(client, email, "goodpass123")
    assert res.status_code == 303
    assert res.headers["location"] == "/"
    assert config.SESSION_COOKIE_NAME in res.cookies

    # The new session cookie works for protected pages.
    res = client.get("/api/admin/users")
    assert res.status_code == 403  # member, but authenticated
    assert client.get("/").status_code == 200


def test_login_email_is_case_insensitive():
    email = _email("case")
    db.add_user(email, name="Case", role="member", password="goodpass123")
    res = _login(_client(), email.upper(), "goodpass123")
    assert res.status_code == 303
    assert res.headers["location"] == "/"


def test_login_wrong_password_rejected():
    email = _email("wrongpw")
    db.add_user(email, name="Wrong PW", role="member", password="goodpass123")
    res = _login(_client(), email, "not-the-password")
    assert res.status_code == 303
    assert res.headers["location"] == "/login?error=invalid_credentials"
    assert config.SESSION_COOKIE_NAME not in res.cookies


def test_login_unknown_email_rejected():
    res = _login(_client(), _email("nobody"), "goodpass123")
    assert res.status_code == 303
    assert res.headers["location"] == "/login?error=invalid_credentials"
    assert config.SESSION_COOKIE_NAME not in res.cookies


def test_login_user_without_password_rejected():
    user = _make_user("nopw", role="member", password=None)
    res = _login(_client(), user["email"], "goodpass123")
    assert res.status_code == 303
    assert res.headers["location"] == "/login?error=invalid_credentials"


def test_login_inactive_user_rejected():
    user = _make_user("inactive", role="member", password="goodpass123")
    db.update_user_account(user["id"], is_active=False)
    res = _login(_client(), user["email"], "goodpass123")
    assert res.status_code == 303
    assert res.headers["location"] == "/login?error=account_inactive"
    assert config.SESSION_COOKIE_NAME not in res.cookies


# ---------------------------------------------------------------------------
# Admin password reset
# ---------------------------------------------------------------------------


def test_admin_resets_member_password_and_old_session_is_invalidated():
    admin = _make_user("admin_reset", role="admin", password="adminpass123")
    member = _make_user("member_reset", role="member", password="oldpass123")

    admin_client = _logged_in_client(admin["email"], "adminpass123")
    member_client = _logged_in_client(member["email"], "oldpass123")
    old_cookie = member_client.cookies.get(config.SESSION_COOKIE_NAME)
    assert old_cookie

    res = admin_client.patch(
        f"/api/admin/users/{member['id']}", json={"password": "newpass456"}
    )
    assert res.status_code == 200
    assert res.json()["status"] == "success"

    # Old session cookie no longer works.
    assert member_client.get("/api/admin/users").status_code == 401
    res = member_client.get("/", follow_redirects=False)
    assert res.status_code == 303
    assert res.headers["location"] == "/login"
    # A copy of the old cookie token is also rejected.
    fresh = _client()
    fresh.cookies.set(config.SESSION_COOKIE_NAME, old_cookie)
    assert fresh.get("/api/admin/users").status_code == 401

    # Old password no longer works, new password works.
    old_try = _login(_client(), member["email"], "oldpass123")
    assert old_try.headers["location"] == "/login?error=invalid_credentials"
    new_client = _logged_in_client(member["email"], "newpass456")
    assert new_client.get("/").status_code == 200


def test_admin_reset_invalidates_own_session():
    admin = _make_user("admin_self", role="admin", password="adminpass123")
    admin_client = _logged_in_client(admin["email"], "adminpass123")

    res = admin_client.patch(
        f"/api/admin/users/{admin['id']}", json={"password": "newadminpass"}
    )
    assert res.status_code == 200

    # The admin's current cookie is now rejected.
    assert admin_client.get("/api/admin/users").status_code == 401

    # Old password fails; new password logs in.
    old_try = _login(_client(), admin["email"], "adminpass123")
    assert old_try.headers["location"] == "/login?error=invalid_credentials"
    new_client = _logged_in_client(admin["email"], "newadminpass")
    assert new_client.get("/api/admin/users").status_code == 200


def test_admin_sets_password_for_user_without_password():
    admin = _make_user("admin_set", role="admin", password="adminpass123")
    user = _make_user("google_only", role="member", password=None)
    admin_client = _logged_in_client(admin["email"], "adminpass123")

    # A pre-existing session (e.g. from Google login) is valid before the change.
    from auth import create_session_token
    old_token = create_session_token(user["id"])
    old_client = _client()
    old_client.cookies.set(config.SESSION_COOKIE_NAME, old_token)
    assert old_client.get("/").status_code == 200

    res = admin_client.patch(
        f"/api/admin/users/{user['id']}", json={"password": "firstpass123"}
    )
    assert res.status_code == 200

    # Setting a password invalidates the old session too.
    assert old_client.get("/api/admin/users").status_code == 401
    assert _logged_in_client(user["email"], "firstpass123").get("/").status_code == 200


def test_admin_reset_rejects_short_password_and_keeps_session():
    admin = _make_user("admin_short", role="admin", password="adminpass123")
    member = _make_user("member_short", role="member", password="oldpass123")
    admin_client = _logged_in_client(admin["email"], "adminpass123")
    member_client = _logged_in_client(member["email"], "oldpass123")

    res = admin_client.patch(
        f"/api/admin/users/{member['id']}", json={"password": "short"}
    )
    assert res.status_code == 400
    assert "8 characters" in res.json()["detail"]

    # Password did not change, so the old session still works.
    assert member_client.get("/").status_code == 200
    assert _login(_client(), member["email"], "oldpass123").headers["location"] == "/"


def test_member_cannot_reset_password():
    admin = _make_user("admin_guard", role="admin", password="adminpass123")
    member = _make_user("member_guard", role="member", password="memberpass123")
    member_client = _logged_in_client(member["email"], "memberpass123")

    res = member_client.patch(
        f"/api/admin/users/{admin['id']}", json={"password": "hackedpass123"}
    )
    assert res.status_code == 403
    # Admin session and password are unaffected.
    assert _login(_client(), admin["email"], "adminpass123").headers["location"] == "/"


def test_login_page_shows_password_updated_notice():
    client = _client()
    res = client.get("/login?notice=password_updated")
    assert res.status_code == 200
    assert "Your password was updated" in res.text
    assert "notice-banner" in res.text


def test_dashboard_exposes_current_user_id_for_self_reset_redirect():
    admin = _make_user("admin_ui", role="admin", password="adminpass123")
    admin_client = _logged_in_client(admin["email"], "adminpass123")
    res = admin_client.get("/")
    assert res.status_code == 200
    assert f"const CURRENT_USER_ID = {admin['id']};" in res.text
    assert "/login?notice=password_updated" in res.text


def test_reset_is_written_to_audit_log():
    admin = _make_user("admin_audit", role="admin", password="adminpass123")
    member = _make_user("member_audit", role="member", password="oldpass123")
    admin_client = _logged_in_client(admin["email"], "adminpass123")

    res = admin_client.patch(
        f"/api/admin/users/{member['id']}", json={"password": "newpass456"}
    )
    assert res.status_code == 200

    logs = db.get_audit_logs(limit=50)
    matches = [
        log
        for log in logs
        if log["action"] == "user_updated" and log["target"] == member["email"]
    ]
    assert matches
    assert "password reset" in (matches[0]["details"] or "")
