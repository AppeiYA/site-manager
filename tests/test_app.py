"""
tests/test_app.py
------------------
Comprehensive test suite for the Site Monitor application, APIs, PDF generator, and database.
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


@pytest.fixture
def client():
    """Create a TestClient for FastAPI endpoints."""
    return TestClient(app)


def test_dashboard_page_renders_html(client):
    """Verify that GET / returns HTML 200 OK dashboard."""
    response = client.get("/")
    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    assert "Site Monitor Control Center" in response.text


def test_status_api_structure(client):
    """Verify that GET /api/status returns properly formatted JSON summary."""
    response = client.get("/api/status")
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


def test_apply_override_api(client):
    """Verify that POST /api/override applies threat override and regenerates PDF."""
    target_url = "https://adeajalaministries.org"
    payload = {
        "url": target_url,
        "override_threat": "Verified Safe (Cloudflare Protection)",
        "is_up": True,
        "is_bot_defender": True
    }

    response = client.post("/api/override", json=payload)
    assert response.status_code == 200
    res_data = response.json()
    assert res_data["status"] == "success"

    # Verify status API reflects override
    status_res = client.get("/api/status")
    status_data = status_res.json()
    for site in status_data["results"]:
        if site["url"] == target_url:
            assert site["override_threat"] == "Verified Safe (Cloudflare Protection)"
            assert site["is_bot_defender"] is True


def test_get_latest_pdf_report(client):
    """Verify that GET /api/pdf/latest generates and returns a PDF document."""
    response = client.get("/api/pdf/latest?report_type=Daily")
    assert response.status_code == 200
    assert response.headers["content-type"] == "application/pdf"
    assert len(response.content) > 500  # Non-empty PDF binary


def test_send_email_error_returns_valid_json(client):
    """
    Verify that when email sending fails (e.g. invalid SMTP auth),
    the endpoint returns a 500 response with structured JSON payload,
    preventing any JSON.parse errors in the frontend.
    """
    with patch("mailer.send_email", side_effect=RuntimeError("SMTP Authentication failed: 535 Bad Credentials")):
        response = client.post("/api/send-email", json={"report_type": "Daily"})

        assert response.status_code == 500
        # Crucial check: Content-Type must be application/json
        assert "application/json" in response.headers["content-type"]

        data = response.json()
        assert data["status"] == "error"
        assert "SMTP Authentication failed" in data["message"]


def test_get_report_history_api(client):
    """Verify that GET /api/reports/history returns sent report records."""
    # Insert dummy history record into DB
    pdf_path = "reports/test_report.pdf"
    db.save_report_history("Daily", "test@example.com", pdf_path, status="SENT")

    response = client.get("/api/reports/history")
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


def test_oauth_status_and_db_token_saving(client):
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
    response = client.get("/api/oauth/status")
    assert response.status_code == 200
    data = response.json()
    assert data["registered"] is True
    assert data["user_email"] == "test_user@gmail.com"


def test_add_and_delete_website_api(client):
    """Verify POST /api/sites, GET /api/sites, and DELETE /api/sites/{id} APIs."""
    # 1. Add site
    new_site_payload = {
        "name": "Test Company Portal",
        "url": "https://testcompanyportal123.com",
        "domain": "testcompanyportal123.com"
    }
    add_res = client.post("/api/sites", json=new_site_payload)
    assert add_res.status_code == 200
    add_data = add_res.json()
    assert add_data["status"] == "success"
    site_info = add_data["site"]
    site_id = site_info["id"]
    assert site_info["name"] == "Test Company Portal"

    # 2. List sites
    list_res = client.get("/api/sites")
    assert list_res.status_code == 200
    sites = list_res.json()["sites"]
    assert any(s["id"] == site_id for s in sites)

    # 3. Delete site
    del_res = client.delete(f"/api/sites/{site_id}")
    assert del_res.status_code == 200
    assert del_res.json()["status"] == "success"

    # 4. Verify site is removed
    list_res2 = client.get("/api/sites")
    sites2 = list_res2.json()["sites"]
    assert not any(s["id"] == site_id for s in sites2)



