"""
tests/test_app.py
-----------------
Test suite for the Site Monitor application after the Phase 0+1 upgrade:
  - Google OAuth login (PIN removed)
  - Role-based access (admin vs member)
  - OAuth state/PKCE validation
  - Login rejection for unknown / inactive accounts
  - Encrypted token round-trip
  - Combined check run
  - API structure and PDF/email endpoints
  - Flake-resistant site add/delete test
"""

import os
import uuid
import pytest
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient

import config
import db
from auth import (
    build_oauth_cookie_value,
    create_session_token,
    encrypt_token,
    decrypt_token,
    verify_session_token,
    STATE_COOKIE_NAME,
)
from pdf_report import generate_pdf_report
import checks


# ---------------------------------------------------------------------------
# Helpers — create real DB users and session cookies for tests
# ---------------------------------------------------------------------------

def _make_user(email: str, role: str = "member", active: bool = True) -> dict:
    """Insert (or upsert) a user and return the user dict."""
    from db import Session, User as UserModel
    session = Session()
    try:
        row = session.query(UserModel).filter(UserModel.email == email).first()
        if row is None:
            row = UserModel(email=email, name="Test User", role=role, is_active=active)
            session.add(row)
        else:
            row.name = "Test User"
            row.role = role
            row.is_active = active
        session.commit()
        session.refresh(row)
        return db._user_to_dict(row)
    finally:
        session.close()


def _session_cookie(user_id: int) -> dict:
    """Return a cookies dict containing a valid session token for user_id."""
    return {config.SESSION_COOKIE_NAME: create_session_token(user_id)}


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def client():
    from app import app
    return TestClient(app, raise_server_exceptions=False)


@pytest.fixture
def admin_user():
    return _make_user("admin_test@example.com", role="admin")


@pytest.fixture
def member_user():
    return _make_user("member_test@example.com", role="member")


@pytest.fixture
def admin_client(admin_user):
    from app import app
    return TestClient(
        app,
        cookies=_session_cookie(admin_user["id"]),
        raise_server_exceptions=False,
    )


@pytest.fixture
def member_client(member_user):
    from app import app
    return TestClient(
        app,
        cookies=_session_cookie(member_user["id"]),
        raise_server_exceptions=False,
    )


# ============================================================================
# Token encryption
# ============================================================================

def test_token_encrypt_decrypt_roundtrip():
    plaintext = "my_super_secret_refresh_token"
    ciphertext = encrypt_token(plaintext)
    assert ciphertext != plaintext
    assert decrypt_token(ciphertext) == plaintext


def test_token_encrypt_produces_different_ciphertext():
    """Fernet includes a random IV; two encryptions of the same value differ."""
    t = "same_token"
    assert encrypt_token(t) != encrypt_token(t)


def test_token_decrypt_rejects_tampered_ciphertext():
    from cryptography.fernet import InvalidToken
    with pytest.raises((InvalidToken, Exception)):
        decrypt_token("not-valid-fernet-data")


# ============================================================================
# Session cookie
# ============================================================================

def test_session_token_valid():
    user = _make_user("session_test@example.com")
    token = create_session_token(user["id"])
    assert verify_session_token(token) == user["id"]


def test_session_token_invalid_signature():
    token = create_session_token(1)
    tampered = token[:-4] + "xxxx"
    assert verify_session_token(tampered) is None


def test_session_token_wrong_format():
    assert verify_session_token("") is None
    assert verify_session_token("nodothere") is None
    assert verify_session_token(None) is None


# ============================================================================
# Unauthenticated access
# ============================================================================

def test_unauthenticated_api_returns_401(client):
    assert client.get("/api/status").status_code == 401
    assert client.post("/api/send-email", json={"report_type": "Daily"}).status_code == 401
    assert client.post("/api/run-check").status_code == 401
    assert client.get("/api/sites").status_code == 401
    assert client.post("/api/override", json={"url": "https://test.com"}).status_code == 401


def test_unauthenticated_dashboard_redirects_to_login(client):
    res = client.get("/", follow_redirects=False)
    assert res.status_code == 303
    assert res.headers["location"] == "/login"


# ============================================================================
# Login page
# ============================================================================

def test_login_page_renders_google_button(client):
    res = client.get("/login")
    assert res.status_code == 200
    assert "Continue with Google" in res.text
    # PIN form must be absent
    assert 'name="pin"' not in res.text
    assert "Access PIN" not in res.text


def test_login_page_shows_error_for_unauthorised(client):
    res = client.get("/login?error=not_authorised")
    assert res.status_code == 200
    assert "authorised" in res.text.lower()


def test_login_page_shows_error_for_inactive(client):
    res = client.get("/login?error=account_inactive")
    assert res.status_code == 200
    assert "deactivated" in res.text.lower()


def test_startup_schema_upgrade_targets_alembic_head():
    from app import _upgrade_database_schema

    with patch("alembic.command.upgrade") as upgrade:
        _upgrade_database_schema()

    upgrade.assert_called_once()
    assert upgrade.call_args.args[1] == "head"


# ============================================================================
# OAuth callback — state / PKCE validation
# ============================================================================

def test_oauth_callback_rejects_missing_state_cookie(client):
    """Callback without the OAuth state cookie must reject with a redirect."""
    res = client.get(
        "/oauth2callback?code=fake_code&state=fake_state",
        follow_redirects=False,
    )
    assert res.status_code == 303
    assert "state_missing" in res.headers["location"]


def test_oauth_callback_rejects_state_mismatch(client):
    """Callback with a valid cookie but wrong state must be rejected."""
    from auth import STATE_COOKIE_NAME as _SCN
    cookie_val = build_oauth_cookie_value("correct_state", "verifier123")
    res = client.get(
        "/oauth2callback?code=fake_code&state=WRONG_STATE",
        cookies={_SCN: cookie_val},
        follow_redirects=False,
    )
    # State mismatch or missing cookie redirect — both are rejections
    assert res.status_code == 303
    loc = res.headers["location"]
    assert "state_mismatch" in loc or "state_missing" in loc or "state_invalid" in loc


def test_oauth_callback_rejects_unknown_email(client):
    """
    Simulate a successful token exchange + ID token verification for an email
    that is NOT in the users table and is not ADMIN_EMAIL.
    """
    state = "valid_state_xyz"
    verifier = "code_verifier_abc"
    cookie_val = build_oauth_cookie_value(state, verifier)

    with patch("app.exchange_code") as mock_exchange, \
         patch("app.verify_id_token") as mock_verify:

        mock_exchange.return_value = {
            "access_token": "tok",
            "refresh_token": "ref",
            "id_token": "signed",
            "expires_in": 3600,
            "scope": "email openid",
        }
        mock_verify.return_value = {
            "email": "stranger@example.com",
            "email_verified": True,
            "name": "Stranger",
        }

        # Ensure the email is not in DB and not the admin
        with patch.object(config, "ADMIN_EMAIL", "admin@example.com"):
            res = client.get(
                f"/oauth2callback?code=abc&state={state}",
                cookies={STATE_COOKIE_NAME: cookie_val},
                follow_redirects=False,
            )

    assert res.status_code == 303
    assert "not_authorised" in res.headers["location"]


def test_oauth_callback_rejects_inactive_user(client):
    """An existing but deactivated user must be refused."""
    inactive = _make_user("inactive_oauth@example.com", role="member", active=False)
    state = "inactive_state_test"
    cookie_val = build_oauth_cookie_value(state, "verifier")

    with patch("app.exchange_code") as mock_exchange, \
         patch("app.verify_id_token") as mock_verify:

        mock_exchange.return_value = {
            "access_token": "tok",
            "refresh_token": "ref",
            "id_token": "signed",
            "expires_in": 3600,
            "scope": "email openid",
        }
        mock_verify.return_value = {
            "email": inactive["email"],
            "email_verified": True,
            "name": "Inactive User",
        }

        res = client.get(
            f"/oauth2callback?code=abc&state={state}",
            cookies={STATE_COOKIE_NAME: cookie_val},
            follow_redirects=False,
        )

    assert res.status_code == 303
    assert "account_inactive" in res.headers["location"]


def test_oauth_callback_admits_known_active_user(client, admin_user):
    """An existing active user completes sign-in and gets a session cookie."""
    state = "good_state"
    cookie_val = build_oauth_cookie_value(state, "verifier_good")

    with patch("app.exchange_code") as mock_exchange, \
         patch("app.verify_id_token") as mock_verify:

        mock_exchange.return_value = {
            "access_token": "good_token",
            "refresh_token": "good_refresh",
            "id_token": "signed",
            "expires_in": 3600,
            "scope": "email openid https://www.googleapis.com/auth/gmail.send",
        }
        mock_verify.return_value = {
            "email": admin_user["email"],
            "email_verified": True,
            "name": "Admin User",
        }

        res = client.get(
            f"/oauth2callback?code=abc&state={state}",
            cookies={STATE_COOKIE_NAME: cookie_val},
            follow_redirects=False,
        )

    assert res.status_code == 303
    assert res.headers["location"] == "/"
    assert config.SESSION_COOKIE_NAME in res.cookies


def test_oauth_callback_provisions_allowlisted_email_as_member(client):
    email = "akintoyepeterpemmanuel@gmail.com"
    state = "allowlisted_state"
    cookie_val = build_oauth_cookie_value(state, "allowlisted_verifier")
    created_user = {
        "id": 456,
        "email": email,
        "name": "Peter Emmanuel",
        "role": "member",
        "is_active": True,
    }

    with patch("app.exchange_code", return_value={
        "access_token": "allowlisted_token",
        "refresh_token": "allowlisted_refresh",
        "id_token": "signed",
        "expires_in": 3600,
        "scope": "email openid",
    }), patch("app.verify_id_token", return_value={
        "email": email,
        "email_verified": True,
        "name": "Peter Emmanuel",
    }), patch("app.db.get_user_by_email", return_value=None), \
         patch("app.db.admin_exists", return_value=True), \
         patch("app.db.create_or_update_user", return_value=created_user) as create_user, \
         patch("app.db.save_oauth_tokens"):
        with patch.object(config, "ALLOWED_EMAILS", {email}):
            res = client.get(
                f"/oauth2callback?code=abc&state={state}",
                cookies={STATE_COOKIE_NAME: cookie_val},
                follow_redirects=False,
            )

    assert res.status_code == 303
    assert res.headers["location"] == "/"
    assert config.SESSION_COOKIE_NAME in res.cookies
    create_user.assert_any_call(email=email, name="Peter Emmanuel", role="member")


# ============================================================================
# Role enforcement
# ============================================================================

def test_member_cannot_add_site(member_client):
    res = member_client.post(
        "/api/sites",
        json={"name": "Blocked Site", "url": "https://blocked.example.com"},
    )
    assert res.status_code == 403


def test_member_cannot_delete_site(member_client):
    res = member_client.delete("/api/sites/1")
    assert res.status_code == 403


def test_member_can_view_sites(member_client):
    res = member_client.get("/api/sites")
    assert res.status_code == 200
    assert "sites" in res.json()


def test_member_can_trigger_check(member_client):
    with patch("app._run_combined_worker"):
        res = member_client.post("/api/run-check")
    # Either "started" or "busy"; not 401 or 403
    assert res.status_code == 200


def test_admin_can_add_and_delete_site(admin_client):
    unique_url = f"https://roletest-{uuid.uuid4().hex[:8]}.example.com"
    with patch("app._run_combined_worker"):
        add_res = admin_client.post(
            "/api/sites",
            json={"name": "Role Test Site", "url": unique_url},
        )
    assert add_res.status_code == 200
    site_id = add_res.json()["site"]["id"]

    del_res = admin_client.delete(f"/api/sites/{site_id}")
    assert del_res.status_code == 200


# ============================================================================
# Deactivation takes effect immediately
# ============================================================================

def test_deactivated_user_session_rejected():
    """A session token for a deactivated user must be refused on the next request."""
    from app import app
    user = _make_user("will_deactivate@example.com", role="member", active=True)
    tc = TestClient(app, raise_server_exceptions=False)

    # Inject the session cookie directly onto the client
    tc.cookies.set(config.SESSION_COOKIE_NAME, create_session_token(user["id"]))

    # Confirm access works while active
    assert tc.get("/api/sites").status_code == 200

    # Deactivate
    _make_user("will_deactivate@example.com", role="member", active=False)

    # Same cookie must now be refused (deactivation is immediate)
    assert tc.get("/api/sites").status_code == 401


# ============================================================================
# Authenticated API behaviour
# ============================================================================

def test_dashboard_renders_for_authenticated_user(admin_client):
    res = admin_client.get("/")
    assert res.status_code == 200
    assert "Site Monitor Control Center" in res.text


def test_status_api_structure(admin_client):
    res = admin_client.get("/api/status")
    assert res.status_code == 200
    data = res.json()
    for key in ("is_checking", "last_check_time", "summary", "results", "current_user"):
        assert key in data
    for key in ("total", "up", "overridden", "down", "bot_defender"):
        assert key in data["summary"]
    assert data["current_user"]["email"].endswith("@example.com")


def test_apply_override_api(admin_client):
    target_url = "https://adeajalaministries.org"
    res = admin_client.post(
        "/api/override",
        json={
            "url": target_url,
            "override_threat": "Verified Safe (Cloudflare Protection)",
            "is_up": True,
            "is_bot_defender": True,
        },
    )
    assert res.status_code == 200
    assert res.json()["status"] == "success"


def test_get_latest_pdf_report(admin_client):
    res = admin_client.get("/api/pdf/latest?report_type=Daily")
    assert res.status_code == 200
    assert res.headers["content-type"] == "application/pdf"
    assert len(res.content) > 500


def test_send_email_returns_prefilled_mailto(admin_client):
    res = admin_client.post("/api/send-email", json={"report_type": "Daily", "recipient": "boss@example.com"})
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "success"
    assert data["mode"] == "mailto"
    assert data["mailto_url"].startswith("mailto:boss%40example.com?subject=")
    assert "body=" in data["mailto_url"]
    assert data["subject"] in data["mailto_url"] or "subject=" in data["mailto_url"]
    assert data["pdf_filename"].endswith(".pdf")
    assert len(data["body"]) <= 1200
    assert len(data["mailto_url"]) <= 3500


def test_get_report_history_api(admin_client):
    db.save_report_history("Daily", "test@example.com", "reports/test_report.pdf", "SENT")
    res = admin_client.get("/api/reports/history")
    assert res.status_code == 200
    data = res.json()
    assert "history" in data
    assert len(data["history"]) > 0
    assert "report_type" in data["history"][0]


# ============================================================================
# PDF generation
# ============================================================================

def test_pdf_generation_direct():
    sample = [
        {
            "site_name": "Test Site A",
            "url": "https://testa.org",
            "is_up": True,
            "error_message": None,
            "response_time_ms": 120.5,
            "ssl_expiry": "2027-01-01",
            "domain_expiry": "2027-06-01",
            "override_threat": None,
            "is_bot_defender": False,
        },
        {
            "site_name": "Test Site B",
            "url": "https://testb.com",
            "is_up": False,
            "error_message": "HTTP 403",
            "response_time_ms": None,
            "ssl_expiry": None,
            "domain_expiry": None,
            "override_threat": "Bot Defender",
            "is_bot_defender": True,
        },
    ]
    out = "reports/unit_test_report.pdf"
    path = generate_pdf_report(
        sample, output_filename=out, report_type="Daily", report_date=datetime.now(timezone.utc)
    )
    assert os.path.exists(path)
    assert os.path.getsize(path) > 1000
    os.remove(path)


# ============================================================================
# Report HTML builders
# ============================================================================

def test_html_report_builders():
    import report as report_mod
    sample = [
        {
            "site_name": "Adeajala Ministries",
            "url": "https://adeajalaministries.org",
            "is_up": True,
            "error_message": None,
            "response_time_ms": 350.0,
            "ssl_expiry": "2027-01-01",
            "domain_expiry": "2027-06-01",
            "override_threat": None,
            "is_bot_defender": False,
        }
    ]
    daily_html = report_mod.build_daily_report_html(sample)
    assert "Daily Website Monitoring Report" in daily_html
    assert "Adeajala Ministries" in daily_html

    weekly_html = report_mod.build_weekly_report_html(sample)
    assert "Weekly Website Monitoring Summary" in weekly_html
    assert "Adeajala Ministries" in weekly_html


def test_email_reports_escape_site_and_user_values():
    import report as report_mod

    sample = [
        {
            "site_name": "<img src=x onerror=alert(1)>",
            "is_up": True,
            "override_threat": "<script>alert(1)</script>",
            "ssl_expiry": "<script>expiry</script>",
        },
        {
            "site_name": "Broken Site",
            "is_up": False,
            "error_message": "<svg onload=alert(1)>",
        },
    ]
    assessment = {
        "site_name": "<script>assessment</script>",
        "overall_status": "<img src=x>",
        "overall_score": 88,
        "categories": {},
        "findings": [],
    }

    with patch("db.get_latest_assessments", return_value=[assessment]):
        daily_html = report_mod.build_daily_report_html(sample)
        weekly_html = report_mod.build_weekly_report_html(sample)

    for html in (daily_html, weekly_html):
        assert "<img src=x onerror=alert(1)>" not in html
        assert "<script>alert(1)</script>" not in html
        assert "<script>expiry</script>" not in html
        assert "<script>assessment</script>" not in html
        assert "&lt;script&gt;assessment&lt;/script&gt;" in html
    assert "<svg onload=alert(1)>" not in daily_html


def test_email_report_includes_assessment_details():
    import report as report_mod
    assessment = {
        "site_name": "Assessment Details Site",
        "overall_score": 88.0,
        "overall_status": "warning",
        "total_findings": 1,
        "categories": {
            "http_security": {"status": "warning", "score": 72.0},
            "vulnerability": {"status": "not_assessed", "score": None},
        },
        "findings": [{"severity": "medium", "description": "Missing CSP header"}],
    }
    with patch("db.get_latest_assessments", return_value=[assessment]):
        html = report_mod._build_assessment_table_html()
    assert "HTTP Security: WARNING (72.0/100)" in html
    assert "Missing CSP header" in html


# ============================================================================
# OAuth status endpoint + per-user token storage
# ============================================================================

def test_oauth_status_and_db_token_saving(admin_client, admin_user):
    db.save_oauth_tokens(
        user_id=admin_user["id"],
        access_token="test_access_token",
        refresh_token_plaintext="test_refresh_token",
        expires_in=3600,
        gmail_granted=True,
    )

    tokens = db.get_oauth_tokens(admin_user["id"])
    assert tokens is not None
    assert tokens["access_token"] == "test_access_token"
    # Refresh token is returned decrypted
    assert tokens["refresh_token"] == "test_refresh_token"
    assert tokens["gmail_granted"] is True

    res = admin_client.get("/api/oauth/status")
    assert res.status_code == 200
    data = res.json()
    assert data["registered"] is True
    assert data["gmail_granted"] is True
    assert data["user_email"] == admin_user["email"]


# ============================================================================
# Site add/delete — flake-resistant via unique URL per run
# ============================================================================

def test_add_and_delete_website_api(admin_client):
    # Use a UUID-based URL to avoid collisions if a previous run left a row
    unique_url = f"https://testportal-{uuid.uuid4().hex[:12]}.example.com"
    payload = {
        "name": "Test Company Portal",
        "url": unique_url,
        "domain": "testportal.example.com",
    }

    # Add
    with patch("app._run_combined_worker"):
        add_res = admin_client.post("/api/sites", json=payload)
    assert add_res.status_code == 200
    add_data = add_res.json()
    assert add_data["status"] == "success"
    site_id = add_data["site"]["id"]
    assert add_data["site"]["name"] == "Test Company Portal"

    # List — site must be present
    list_res = admin_client.get("/api/sites")
    assert list_res.status_code == 200
    assert any(s["id"] == site_id for s in list_res.json()["sites"])

    # Delete
    del_res = admin_client.delete(f"/api/sites/{site_id}")
    assert del_res.status_code == 200

    # Confirm removed
    list_res2 = admin_client.get("/api/sites")
    assert not any(s["id"] == site_id for s in list_res2.json()["sites"])


# ============================================================================
# Domain check
# ============================================================================

def test_check_domain_rdap_mock():
    mock_data = {
        "events": [
            {"eventAction": "registration", "eventDate": "2020-01-01T00:00:00Z"},
            {"eventAction": "expiration", "eventDate": "2028-09-14T04:00:00Z"},
        ]
    }
    with patch("requests.get") as mock_get:
        mock_get.return_value.status_code = 200
        mock_get.return_value.json.return_value = mock_data
        result = checks.check_domain("example.com")
    assert result["domain_error"] is None
    assert result["domain_expiry"].year == 2028
    assert result["domain_expiry"].month == 9
