"""
tests/test_app.py
------------------
Comprehensive test suite for the Site Monitor application, APIs, PDF generator,
database, domain expiry check engine, and non-bypassable authentication system.
"""

import os
import pytest
from datetime import datetime, timezone
from unittest.mock import patch

from fastapi.testclient import TestClient
import config
import db
from app import app, runtime_state, format_results
from pdf_report import generate_pdf_report
import checks


@pytest.fixture
def client():
    """Create an unauthenticated TestClient for FastAPI endpoints."""
    return TestClient(app)


@pytest.fixture
def auth_client():
    """Create an authenticated TestClient supplying the master Access PIN in headers."""
    return TestClient(app, headers={"X-Access-Pin": config.ACCESS_PIN})


# ============================================================================
# Authentication & Security Tests
# ============================================================================

def test_unauthenticated_api_returns_401(client):
    """Verify that protected API endpoints reject requests without PIN with 401."""
    # Test multiple sensitive endpoints
    assert client.get("/api/status").status_code == 401
    assert client.post("/api/send-email", json={"report_type": "Daily"}).status_code == 401
    assert client.post("/api/run-check").status_code == 401
    assert client.get("/api/sites").status_code == 401
    assert client.post("/api/override", json={"url": "https://test.com"}).status_code == 401


def test_unauthenticated_dashboard_redirects_to_login(client):
    """Verify that visiting GET / without authentication redirects to /login."""
    response = client.get("/", follow_redirects=False)
    assert response.status_code == 303
    assert response.headers["location"] == "/login"


def test_login_page_renders_cleanly(client):
    """Verify that GET /login returns the login screen HTML."""
    response = client.get("/login")
    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    assert "Unlock Dashboard" in response.text or "Access PIN" in response.text


def test_login_failure_invalid_pin(client):
    """Verify that submitting an incorrect PIN fails with 401."""
    # JSON payload
    res_json = client.post("/login", json={"pin": "wrong_pin_1234"})
    assert res_json.status_code == 401
    assert res_json.json()["status"] == "error"

    # Form payload
    res_form = client.post("/login", data={"pin": "wrong_pin_1234"})
    assert res_form.status_code == 401
    assert "Invalid Access PIN" in res_form.text


def test_login_success_and_session_cookie(client):
    """Verify that submitting the correct PIN sets the session cookie and allows dashboard access."""
    res = client.post("/login", json={"pin": config.ACCESS_PIN})
    assert res.status_code == 200
    assert config.SESSION_COOKIE_NAME in res.cookies

    # Access protected dashboard using the issued cookie
    dash_res = client.get("/", cookies=res.cookies)
    assert dash_res.status_code == 200
    assert "Site Monitor Control Center" in dash_res.text


def test_logout_clears_session_cookie(client):
    """Verify that /logout clears the session cookie and redirects to /login."""
    res = client.get("/logout", follow_redirects=False)
    assert res.status_code == 303
    assert res.headers["location"] == "/login"


# ============================================================================
# Authenticated Functional Tests
# ============================================================================

def test_dashboard_page_renders_html(auth_client):
    """Verify that GET / returns HTML 200 OK dashboard when authenticated."""
    response = auth_client.get("/")
    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    assert "Site Monitor Control Center" in response.text


def test_status_api_structure(auth_client):
    """Verify that GET /api/status returns properly formatted JSON summary when authenticated."""
    response = auth_client.get("/api/status")
    assert response.status_code == 200
    data = response.json()

    assert "is_checking" in data
    assert "recipient_email" in data
    assert "sender_email" in data
    assert "summary" in data
    assert "results" in data

    summary = data["summary"]
    for key in ["total", "up", "overridden", "down", "bot_defender"]:
        assert key in summary


def test_apply_override_api(auth_client):
    """Verify that POST /api/override applies threat override and regenerates PDF."""
    target_url = "https://adeajalaministries.org"
    payload = {
        "url": target_url,
        "override_threat": "Verified Safe (Cloudflare Protection)",
        "is_up": True,
        "is_bot_defender": True
    }

    response = auth_client.post("/api/override", json=payload)
    assert response.status_code == 200
    res_data = response.json()
    assert res_data["status"] == "success"

    # Verify status API reflects override
    status_res = auth_client.get("/api/status")
    status_data = status_res.json()
    for site in status_data["results"]:
        if site["url"] == target_url:
            assert site["override_threat"] == "Verified Safe (Cloudflare Protection)"
            assert site["is_bot_defender"] is True


def test_get_latest_pdf_report(auth_client):
    """Verify that GET /api/pdf/latest generates and returns a PDF document."""
    response = auth_client.get("/api/pdf/latest?report_type=Daily")
    assert response.status_code == 200
    assert response.headers["content-type"] == "application/pdf"
    assert len(response.content) > 500  # Non-empty PDF binary


def test_send_email_error_returns_valid_json(auth_client):
    """
    Verify that when email sending fails (e.g. invalid SMTP auth),
    the endpoint returns a 500 response with structured JSON payload.
    """
    with patch("mailer.send_email", side_effect=RuntimeError("SMTP Authentication failed: 535 Bad Credentials")):
        response = auth_client.post("/api/send-email", json={"report_type": "Daily"})

        assert response.status_code == 500
        assert "application/json" in response.headers["content-type"]

        data = response.json()
        assert data["status"] == "error"
        assert "SMTP Authentication failed" in data["message"]


def test_get_report_history_api(auth_client):
    """Verify that GET /api/reports/history returns sent report records."""
    pdf_path = "reports/test_report.pdf"
    db.save_report_history("Daily", "test@example.com", pdf_path, status="SENT")

    response = auth_client.get("/api/reports/history")
    assert response.status_code == 200
    data = response.json()
    assert "history" in data
    assert len(data["history"]) > 0
    latest = data["history"][0]
    assert "report_type" in latest
    assert "recipient" in latest
    assert "status" in latest


def test_pdf_generation_direct():
    """Direct unit test for generate_pdf_report utility."""
    sample_data = [
        {
            "site_name": "Test Site A",
            "url": "https://testa.org",
            "is_up": True,
            "error_message": None,
            "response_time_ms": 120.5,
            "ssl_expiry": "2027-01-01",
            "domain_expiry": "2027-06-01",
            "override_threat": None,
            "is_bot_defender": False
        },
        {
            "site_name": "Test Site B (Cloudflare)",
            "url": "https://testb.com",
            "is_up": False,
            "error_message": "HTTP 403 Forbidden",
            "response_time_ms": None,
            "ssl_expiry": None,
            "domain_expiry": None,
            "override_threat": "Protected by Bot Defender",
            "is_bot_defender": True
        }
    ]

    output_path = "reports/unit_test_report.pdf"
    now = datetime.now(timezone.utc)
    res_path = generate_pdf_report(sample_data, output_filename=output_path, report_type="Daily", report_date=now)

    assert os.path.exists(res_path)
    assert os.path.getsize(res_path) > 1000
    if os.path.exists(res_path):
        os.remove(res_path)


def test_html_report_building_dict_and_object():
    """Verify that build_daily_report_html and build_weekly_report_html accept dicts without AttributeError."""
    import report
    sample_dicts = [
        {
            "site_name": "Adeajala Ministries",
            "url": "https://adeajalaministries.org",
            "is_up": True,
            "error_message": None,
            "response_time_ms": 350.0,
            "ssl_expiry": "2027-01-01",
            "domain_expiry": "2027-06-01",
            "override_threat": None,
            "is_bot_defender": False
        }
    ]

    daily_html = report.build_daily_report_html(sample_dicts)
    assert "Daily Website Monitoring Report" in daily_html
    assert "Adeajala Ministries" in daily_html

    weekly_html = report.build_weekly_report_html(sample_dicts)
    assert "Weekly Website Monitoring Summary" in weekly_html
    assert "Adeajala Ministries" in weekly_html


def test_email_report_includes_assessment_details():
    import report

    assessment = {
        "site_name": "Assessment Details Site",
        "overall_score": 88.0,
        "overall_status": "warning",
        "total_findings": 1,
        "categories": {
            "http_security": {"status": "warning", "score": 72.0},
            "vulnerability": {"status": "not_assessed", "score": None},
        },
        "findings": [
            {
                "severity": "medium",
                "description": "Missing Content-Security-Policy header",
            }
        ],
    }

    with patch("db.get_latest_assessments", return_value=[assessment]):
        html = report._build_assessment_table_html()

    assert "HTTP Security: WARNING (72.0/100)" in html
    assert "Vulnerability: NOT ASSESSED (N/A)" in html
    assert "Missing Content-Security-Policy header" in html


def test_oauth_status_and_db_token_saving(auth_client):
    """Verify that OAuth status endpoint and token DB persistence function work as expected."""
    # 1. Save dummy token
    db.save_oauth_tokens(
        access_token="test_access_token",
        refresh_token="test_refresh_token",
        expires_in=3600,
        user_email="test_user@gmail.com"
    )

    tokens = db.get_oauth_tokens()
    assert tokens is not None
    assert tokens["access_token"] == "test_access_token"
    assert tokens["refresh_token"] == "test_refresh_token"
    assert tokens["user_email"] == "test_user@gmail.com"

    # 2. Check /api/oauth/status API
    response = auth_client.get("/api/oauth/status")
    assert response.status_code == 200
    data = response.json()
    assert data["registered"] is True
    assert data["user_email"] == "test_user@gmail.com"


def test_add_and_delete_website_api(auth_client):
    """Verify POST /api/sites, GET /api/sites, and DELETE /api/sites/{id} APIs."""
    # 1. Add site
    new_site_payload = {
        "name": "Test Company Portal",
        "url": "https://testcompanyportal123.com",
        "domain": "testcompanyportal123.com"
    }
    add_res = auth_client.post("/api/sites", json=new_site_payload)
    assert add_res.status_code == 200
    add_data = add_res.json()
    assert add_data["status"] == "success"
    site_info = add_data["site"]
    site_id = site_info["id"]
    assert site_info["name"] == "Test Company Portal"

    # 2. List sites
    list_res = auth_client.get("/api/sites")
    assert list_res.status_code == 200
    sites = list_res.json()["sites"]
    assert any(s["id"] == site_id for s in sites)

    # 3. Delete site
    del_res = auth_client.delete(f"/api/sites/{site_id}")
    assert del_res.status_code == 200
    assert del_res.json()["status"] == "success"

    # 4. Verify site is removed
    list_res2 = auth_client.get("/api/sites")
    sites2 = list_res2.json()["sites"]
    assert not any(s["id"] == site_id for s in sites2)


def test_check_domain_rdap_mock():
    """Verify that check_domain correctly parses RDAP response dates."""
    mock_rdap_data = {
        "events": [
            {"eventAction": "registration", "eventDate": "2020-01-01T00:00:00Z"},
            {"eventAction": "expiration", "eventDate": "2028-09-14T04:00:00Z"}
        ]
    }
    with patch("requests.get") as mock_get:
        mock_get.return_value.status_code = 200
        mock_get.return_value.json.return_value = mock_rdap_data

        result = checks.check_domain("example.com")
        assert result["domain_error"] is None
        assert result["domain_expiry"] is not None
        assert result["domain_expiry"].year == 2028
        assert result["domain_expiry"].month == 9
