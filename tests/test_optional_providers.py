"""
tests/test_optional_providers.py
--------------------------------
Coverage for the final optional-provider stack (urlscan.io, Sucuri, Qualys
SSL Labs, OWASP ZAP), composite security scoring, orchestrator merging, and
enum-safe persistence/history.
"""

from unittest.mock import MagicMock, patch

import db
import config
from assessments.base import AssessmentStatus, CategoryResult, Severity
from assessments.scoring import calculate_overall_assessment
from assessments.threat.sucuri import SucuriSiteCheckAdapter
from assessments.threat.urlscan import UrlscanAdapter
from assessments.orchestrator import AssessmentOrchestrator


def _response(status_code=200, payload=None, text=""):
    resp = MagicMock()
    resp.status_code = status_code
    resp.json.return_value = payload if payload is not None else {}
    resp.text = text
    return resp


# --- urlscan.io optional browser inspection ------------------------------

def test_urlscan_clean_verdict():
    adapter = UrlscanAdapter(api_key="mock_key")
    payload = {
        "results": [
            {
                "_id": "scan-1",
                "verdicts": {
                    "overall": {"malicious": False, "score": 0, "categories": []},
                    "urlscan": {"malicious": False},
                },
                "screenshot": "https://urlscan.io/screenshots/scan-1.png",
            }
        ]
    }
    with patch(
        "assessments.threat.urlscan.resilient_request",
        return_value=_response(200, payload),
    ):
        result = adapter.assess("https://example.com", "example.com")

    assert result.status == AssessmentStatus.HEALTHY
    assert result.score == 100.0
    assert result.raw_metadata["verdict"] == "clean"


def test_urlscan_malicious_verdict():
    adapter = UrlscanAdapter(api_key="mock_key")
    payload = {
        "results": [
            {
                "_id": "scan-2",
                "verdicts": {
                    "overall": {
                        "malicious": True,
                        "score": 100,
                        "categories": ["phishing"],
                    },
                    "urlscan": {"malicious": True},
                },
            }
        ]
    }
    with patch(
        "assessments.threat.urlscan.resilient_request",
        return_value=_response(200, payload),
    ):
        result = adapter.assess("https://example.com", "example.com")

    assert result.status == AssessmentStatus.CRITICAL
    assert result.score == 0.0
    assert len(result.findings) == 1


def test_urlscan_requires_api_key():
    adapter = UrlscanAdapter(api_key="")
    result = adapter.assess("https://example.com", "example.com")
    assert result.status == AssessmentStatus.NOT_ASSESSED
    assert "not configured" in result.error_message.lower()


# --- Sucuri SiteCheck optional malware monitoring ------------------------

def test_sucuri_clean():
    adapter = SucuriSiteCheckAdapter()
    adapter.is_enabled = True
    with patch(
        "assessments.threat.sucuri.resilient_request",
        return_value=_response(200, {"warnings": {}, "blacklists": []}),
    ):
        result = adapter.assess("https://example.com", "example.com")

    assert result.status == AssessmentStatus.HEALTHY
    assert result.score == 100.0


def test_sucuri_blacklist_detection():
    adapter = SucuriSiteCheckAdapter()
    adapter.is_enabled = True
    payload = {
        "warnings": {},
        "blacklists": [
            {"vendor": "Google", "blacklisted": True},
            {"vendor": "Norton", "blacklisted": False},
        ],
    }
    with patch(
        "assessments.threat.sucuri.resilient_request",
        return_value=_response(200, payload),
    ):
        result = adapter.assess("https://example.com", "example.com")

    assert result.status == AssessmentStatus.CRITICAL
    assert "Google" in result.raw_metadata["blacklisted_vendors"]


def test_sucuri_site_issue_remediation():
    adapter = SucuriSiteCheckAdapter()
    adapter.is_enabled = True
    payload = {
        "warnings": {
            "site_issue": [
                {
                    "type": "Site issue",
                    "location": "https://example.com/missing.html",
                    "msg": "404 Not Found",
                }
            ]
        },
        "blacklists": [],
    }
    with patch(
        "assessments.threat.sucuri.resilient_request",
        return_value=_response(200, payload),
    ):
        result = adapter.assess("https://example.com", "example.com")

    assert result.status == AssessmentStatus.WARNING
    assert result.findings[0].evidence
    assert "broken internal links" in result.findings[0].remediation


# --- Scoring & orchestration ---------------------------------------------

def test_security_category_is_combined_once():
    results = {
        "http_security": CategoryResult(
            category="http_security",
            provider="native_http_security",
            status=AssessmentStatus.HEALTHY,
            score=100.0,
        ),
        "vulnerability": CategoryResult(
            category="vulnerability",
            provider="owasp_zap",
            status=AssessmentStatus.WARNING,
            score=50.0,
        ),
        "availability": CategoryResult(
            category="availability",
            provider="uptimerobot",
            status=AssessmentStatus.HEALTHY,
            score=100.0,
        ),
    }

    report = calculate_overall_assessment(
        "https://example.com", "example.com", "Example", results
    )

    # 100 * 0.6 + 50 * 0.4 = 80
    assert report.category_scores["security"] == 80.0
    # overall = (100 * .25 + 80 * .25) / .5 = 90
    assert report.overall_score == 90.0
    assert report.overall_status == AssessmentStatus.WARNING


def test_orchestrator_kept_provider_stack():
    orchestrator = AssessmentOrchestrator()

    def cat(name, provider, status, score):
        return CategoryResult(category=name, provider=provider, status=status, score=score)

    with patch("assessments.orchestrator.validate_target_url", return_value="https://example.com"), \
         patch.object(orchestrator.native_dns, "assess", return_value=cat("dns", "native_dns", AssessmentStatus.HEALTHY, 100.0)), \
         patch.object(orchestrator.http_sec, "assess", return_value=cat("http_security", "native_http", AssessmentStatus.HEALTHY, 90.0)), \
         patch.object(orchestrator.native_ssl, "assess", return_value=cat("ssl_tls", "native_ssl", AssessmentStatus.HEALTHY, 100.0)), \
         patch.object(orchestrator.ssl_labs, "assess", return_value=cat("ssl_tls", "ssl_labs", AssessmentStatus.HEALTHY, 80.0)), \
         patch.object(orchestrator.pagespeed, "assess", return_value=cat("performance", "google_pagespeed", AssessmentStatus.HEALTHY, 90.0)), \
         patch.object(orchestrator.uptimerobot, "assess", return_value=cat("availability", "uptimerobot", AssessmentStatus.HEALTHY, 100.0)), \
         patch.object(orchestrator.threat_intel, "assess", return_value=cat("malware_reputation", "threat_intel", AssessmentStatus.HEALTHY, 100.0)), \
         patch.object(orchestrator.native_tech, "assess", return_value=cat("technology", "native_tech", AssessmentStatus.HEALTHY, 100.0)), \
         patch.object(orchestrator.zap, "assess", return_value=cat("vulnerability", "zap", AssessmentStatus.NOT_ASSESSED, None)):
        orchestrator.ssl_labs.is_enabled = True

        report = orchestrator.assess_site(
            {"name": "Example", "url": "https://example.com", "domain": "example.com"}
        )

    assert report.categories["performance"].provider == "google_pagespeed"
    assert "security" in report.categories
    # Native SSL 100 and Qualys 80 merge into 92.
    assert report.category_scores["ssl_tls"] == 92.0
    assert report.categories["ssl_tls"].raw_metadata["qualys_ssllabs"]["score"] == 80.0


# --- Enum-safe persistence & history API ---------------------------------

def test_assessment_persistence_enum_values_and_history():
    from fastapi.testclient import TestClient
    from app import app

    site_name = "Enum Serialization Test Site"
    report = {
        "site_name": site_name,
        "url": "https://enum-test.example",
        "domain": "enum-test.example",
        "overall_score": 88.0,
        "overall_status": AssessmentStatus.HEALTHY,
        "category_scores": {
            "availability": 100.0,
            "performance": 90.0,
            "http_security": 100.0,
            "vulnerability": 50.0,
            "dns": 100.0,
            "ssl_tls": 100.0,
        },
        "category_statuses": {
            "availability": AssessmentStatus.HEALTHY,
            "malware_reputation": AssessmentStatus.HEALTHY,
        },
        "categories": {},
        "findings": [
            {
                "category": "vulnerability",
                "severity": Severity.HIGH,
                "description": "Test finding",
                "affected_component": "Test component",
                "evidence": "evidence",
                "remediation": "fix it",
                "provider": "test_provider",
            }
        ],
    }

    first_id = db.save_assessment_report(report)
    second_id = db.save_assessment_report({**report, "overall_score": 91.0})
    assert first_id and second_id

    stored = db.get_latest_assessment_for_site(site_name)
    assert stored["overall_status"] == "healthy"
    assert stored["malware_status"] == "healthy"
    assert stored["security_score"] == 80.0  # (100 * .6) + (50 * .4)
    assert stored["findings"][0]["severity"] == "high"
    assert stored["overall_score"] == 91.0

    history = db.get_assessment_history(site_name, limit=5)
    assert len(history) >= 2

    # PIN auth removed — use a session cookie.
    from auth import create_session_token as _cst
    test_admin = db.create_or_update_user(
        email="optional_test_admin@example.com", name="Test Admin", role="admin"
    )
    client = TestClient(app, cookies={config.SESSION_COOKIE_NAME: _cst(test_admin["id"])})
    resp = client.get(f"/api/assessments/{site_name}/history")
    assert resp.status_code == 200
    assert resp.json()["total"] >= 2
