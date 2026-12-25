"""
tests/test_assessments.py
-------------------------
Automated test suite for assessment adapters, result normalization,
scoring engine, and orchestrator with mocked responses.
"""

import ssl
from datetime import datetime, timedelta, timezone
from unittest.mock import patch, MagicMock
from assessments.base import AssessmentStatus, Severity, Finding, CategoryResult
from assessments.scoring import calculate_overall_assessment
from assessments.dns.native_dns import NativeDNSAdapter
from assessments.http_security.native_http import NativeHTTPSecurityAdapter
from assessments.ssl_tls.native_ssl import NativeSSLAdapter
from assessments.availability.uptimerobot import UptimeRobotAdapter
from assessments.performance.pagespeed import PageSpeedAdapter
from assessments.threat.virustotal import VirusTotalAdapter
from assessments.threat.aggregator import ThreatIntelligenceAggregator
from assessments.orchestrator import AssessmentOrchestrator


# --- Test Scoring Engine ---

def test_scoring_engine_calculation():
    cat_results = {
        "availability": CategoryResult(
            category="availability",
            provider="uptimerobot",
            status=AssessmentStatus.HEALTHY,
            score=100.0,
        ),
        "dns": CategoryResult(
            category="dns",
            provider="native_dns",
            status=AssessmentStatus.HEALTHY,
            score=90.0,
        ),
        "http_security": CategoryResult(
            category="http_security",
            provider="native_http_security",
            status=AssessmentStatus.WARNING,
            score=70.0,
        ),
        "performance": CategoryResult(
            category="performance",
            provider="google_pagespeed",
            status=AssessmentStatus.NOT_ASSESSED,
            score=None,
        ),
    }

    report = calculate_overall_assessment("https://example.com", "example.com", "Example", cat_results)
    assert report.overall_score is not None
    assert 70.0 <= report.overall_score <= 100.0
    assert report.overall_status == AssessmentStatus.WARNING
    assert "performance" in report.unassessed_categories


def test_scoring_critical_override():
    cat_results = {
        "availability": CategoryResult(
            category="availability",
            provider="uptimerobot",
            status=AssessmentStatus.HEALTHY,
            score=100.0,
        ),
        "malware_reputation": CategoryResult(
            category="malware_reputation",
            provider="virustotal",
            status=AssessmentStatus.CRITICAL,
            score=0.0,
        ),
    }
    report = calculate_overall_assessment("https://example.com", "example.com", "Example", cat_results)
    assert report.overall_status == AssessmentStatus.CRITICAL


# --- Test Native DNS Adapter ---

def test_native_dns_adapter_mocked():
    adapter = NativeDNSAdapter()
    with patch("dns.resolver.Resolver.resolve") as mock_resolve:
        # Mock answers for A, AAAA, MX, NS, TXT
        mock_a = MagicMock()
        mock_a.__iter__.return_value = ["93.184.216.34"]
        mock_resolve.return_value = mock_a

        result = adapter.assess("https://example.com", "example.com")
        assert result.category == "dns"
        assert result.provider == "native_dns"
        assert result.status in (AssessmentStatus.HEALTHY, AssessmentStatus.WARNING)


# --- Test Native HTTP Security Adapter ---

def test_native_http_security_adapter_mocked():
    adapter = NativeHTTPSecurityAdapter()

    def mock_safe_req(url, **kwargs):
        resp = MagicMock()
        resp.url = url
        if any(url.endswith(p) for p in ("/.env", "/.git/config", "/wp-config.php", "/phpinfo.php", "/server-status")):
            resp.status_code = 404
            resp.content = b"Not Found"
            resp.text = "Not Found"
            resp.headers = {}
        else:
            resp.status_code = 200
            resp.headers = {
                "Content-Security-Policy": "default-src 'self'",
                "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
                "Referrer-Policy": "strict-origin-when-cross-origin",
                "Permissions-Policy": "geolocation=()",
            }
            resp.cookies = []
            resp.content = b"<html>OK</html>"
            resp.text = "<html>OK</html>"
        return resp

    with patch("assessments.http_security.native_http.safe_request", side_effect=mock_safe_req):
        result = adapter.assess("https://example.com", "example.com")
        assert result.category == "http_security"
        assert result.status == AssessmentStatus.HEALTHY
        assert result.score == 100.0
        assert len(result.findings) == 0


# --- Test UptimeRobot Adapter ---

def test_uptimerobot_adapter_mocked():
    adapter = UptimeRobotAdapter(api_key="mock_key")
    mock_data = {
        "stat": "ok",
        "monitors": [
            {
                "id": 12345,
                "friendly_name": "Example",
                "status": 2,  # UP
                "custom_uptime_ratio": "100-100-100",
                "average_response_time": "120",
                "logs": [],
            }
        ]
    }
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = mock_data

    with patch("assessments.availability.uptimerobot.resilient_request", return_value=mock_resp):
        result = adapter.assess("https://example.com", "example.com")
        assert result.status == AssessmentStatus.HEALTHY
        assert result.score == 100.0


# --- Test Google PageSpeed Adapter ---

def test_pagespeed_adapter_mocked():
    adapter = PageSpeedAdapter(api_key="mock_key")
    mock_data = {
        "lighthouseResult": {
            "categories": {"performance": {"score": 0.95}},
            "audits": {
                "first-contentful-paint": {"displayValue": "0.8 s"},
                "largest-contentful-paint": {"displayValue": "1.2 s"},
                "cumulative-layout-shift": {"displayValue": "0.01"},
                "total-blocking-time": {"displayValue": "50 ms"},
                "speed-index": {"displayValue": "1.0 s"},
                "server-response-time": {"displayValue": "100 ms"},
                "total-byte-weight": {"numericValue": 500000},
                "network-requests": {"details": {"items": [{}, {}]}},
            }
        }
    }
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = mock_data

    with patch("assessments.performance.pagespeed.resilient_request", return_value=mock_resp):
        result = adapter.assess("https://example.com", "example.com")
        assert result.status == AssessmentStatus.HEALTHY
        assert result.score == 95.0
        assert result.raw_metadata["largest_contentful_paint"] == "1.2 s"


# --- Test VirusTotal Adapter ---

def test_virustotal_adapter_mocked():
    adapter = VirusTotalAdapter(api_key="mock_key")
    mock_data = {
        "data": {
            "attributes": {
                "last_analysis_stats": {
                    "malicious": 0,
                    "suspicious": 0,
                    "harmless": 85,
                    "undetected": 5,
                },
                "reputation": 90,
            }
        }
    }
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = mock_data

    with patch("assessments.threat.virustotal.resilient_request", return_value=mock_resp):
        result = adapter.assess("https://example.com", "example.com")
        assert result.status == AssessmentStatus.HEALTHY
        assert result.score == 100.0


# --- Test Qualys SSL Labs Adapter ---

def test_ssllabs_adapter_mocked():
    from assessments.ssl_tls.ssllabs import SSLLabsAdapter
    adapter = SSLLabsAdapter()
    mock_data = {
        "status": "READY",
        "endpoints": [
            {
                "grade": "A+",
                "ipAddress": "93.184.216.34",
                "details": {
                    "heartbleed": False,
                    "poodleTls": 0,
                    "forwardSecrecy": 4,
                }
            }
        ]
    }
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = mock_data

    with patch("assessments.ssl_tls.ssllabs.resilient_request", return_value=mock_resp):
        result = adapter.assess("https://example.com", "example.com")
        assert result.status == AssessmentStatus.HEALTHY
        assert result.score == 100.0
        assert result.raw_metadata["grade"] == "A+"



# --- Test Threat Intelligence Multi-Engine Aggregator ---

def test_threat_intelligence_aggregator():
    aggregator = ThreatIntelligenceAggregator()
    # Mock all child adapters (VirusTotal, urlscan, Sucuri)
    mock_clean = CategoryResult(
        category="malware_reputation",
        provider="virustotal",
        status=AssessmentStatus.HEALTHY,
        score=100.0,
        raw_metadata={"verdict": "clean"},
    )
    with patch.object(aggregator.adapters[0], "assess", return_value=mock_clean), \
         patch.object(aggregator.adapters[1], "assess", return_value=mock_clean), \
         patch.object(aggregator.adapters[2], "assess", return_value=mock_clean):
        res = aggregator.assess("https://example.com", "example.com")
        assert res.status == AssessmentStatus.HEALTHY
        assert "Notice: Remote reputation checks cannot guarantee" in res.evidence


# --- Test Native Technology Adapter ---

def test_native_technology_adapter_mocked():
    from assessments.tech.native_tech import NativeTechnologyAdapter
    adapter = NativeTechnologyAdapter()

    mock_resp = MagicMock()
    mock_resp.headers = {
        "Server": "nginx/1.24.0",
        "X-Powered-By": "PHP/8.2.0",
        "cf-ray": "8482498274",
    }
    mock_resp.text = '<html><head><meta name="generator" content="WordPress 6.4.2" /></head><body><div class="wp-block-group"></div></body></html>'

    with patch("assessments.tech.native_tech.safe_request", return_value=mock_resp):
        result = adapter.assess("https://example.com", "example.com")
        assert result.category == "technology"
        assert result.status == AssessmentStatus.HEALTHY
        assert result.raw_metadata["is_wordpress"] is True
        assert "WordPress" in result.raw_metadata["detected"]["cms"]
        assert "nginx/1.24.0" in result.raw_metadata["detected"]["web_servers"]
        assert "Cloudflare" in result.raw_metadata["detected"]["cdn"]
        assert len(result.findings) >= 1



# --- Test Assessment API Endpoints & Persistence ---

def test_assessment_endpoints_and_db():
    from fastapi.testclient import TestClient
    from app import app
    import config
    import db

    # Seed an assessment report
    report_dict = {
        "site_name": "Test Site API",
        "url": "https://test-site-api.com",
        "domain": "test-site-api.com",
        "overall_score": 92.5,
        "overall_status": "healthy",
        "category_scores": {"availability": 100.0, "performance": 85.0, "dns": 95.0},
        "category_statuses": {"availability": "healthy", "performance": "healthy", "dns": "healthy"},
        "categories": {},
        "total_findings": 1,
        "findings": [
            {
                "category": "performance",
                "severity": "low",
                "description": "CSS optimization recommended",
                "affected_component": "CSS",
                "evidence": "12kb unused",
                "remediation": "Minify CSS",
                "provider": "google_pagespeed",
            }
        ],
    }
    run_id = db.save_assessment_report(report_dict)
    assert run_id is not None

    # Create a test admin and use a session cookie — PIN auth has been removed.
    import db as _db
    from auth import create_session_token as _cst
    import config as _cfg
    test_admin = _db.create_or_update_user(
        email="assess_test_admin@example.com", name="Test Admin", role="admin"
    )
    session_token = _cst(test_admin["id"])
    client = TestClient(app, cookies={_cfg.SESSION_COOKIE_NAME: session_token})

    # Test GET /api/assessments
    resp = client.get("/api/assessments")
    assert resp.status_code == 200
    data = resp.json()
    assert "assessments" in data

    # Test GET /api/assessments/{site_name}
    resp_site = client.get("/api/assessments/Test Site API")
    assert resp_site.status_code == 200
    site_data = resp_site.json().get("assessment")
    assert site_data["site_name"] == "Test Site API"
    assert site_data["overall_score"] == 92.5
    assert len(site_data["findings"]) == 1


# --- Test Directory Listing Exposure Detection ---

def test_directory_listing_exposure_detected():
    adapter = NativeHTTPSecurityAdapter()

    def mock_safe_req(url, **kwargs):
        resp = MagicMock()
        resp.url = url
        if "/images/" in url:
            resp.status_code = 200
            resp.text = "<html><head><title>Index of /images</title></head><body><h1>Index of /images</h1></body></html>"
            resp.content = resp.text.encode()
            resp.headers = {"content-type": "text/html"}
        elif any(url.endswith(p) for p in ("/.env", "/.git/config", "/wp-config.php", "/phpinfo.php", "/server-status")):
            resp.status_code = 404
            resp.text = "Not found"
            resp.content = b"Not found"
            resp.headers = {}
        else:
            resp.status_code = 200
            resp.headers = {
                "Content-Security-Policy": "default-src 'self'",
                "Strict-Transport-Security": "max-age=31536000",
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
                "Referrer-Policy": "strict-origin",
                "Permissions-Policy": "geolocation=()",
            }
            resp.cookies = []
            resp.text = "<html>OK</html>"
            resp.content = b"<html>OK</html>"
        return resp

    with patch("assessments.http_security.native_http.safe_request", side_effect=mock_safe_req):
        res = adapter.assess("https://example.com", "example.com")
        assert "/images/" in res.raw_metadata.get("exposed_directory_listings", [])
        assert any("Directory listing enabled on /images/" in f.description for f in res.findings)


# --- Test Native SSL Adapter TLS Negotiation ---

def test_native_ssl_adapter_mocked():
    adapter = NativeSSLAdapter()
    mock_cert = {
        "notAfter": (datetime.now(timezone.utc) + timedelta(days=365)).strftime("%b %d %H:%M:%S %Y GMT"),
        "issuer": ((("organizationName", "Let's Encrypt"),),),
        "subject": ((("commonName", "example.com"),),),
        "subjectAltName": (("DNS", "example.com"),),
    }

    with patch("assessments.ssl_tls.native_ssl.socket.create_connection"), \
         patch("assessments.ssl_tls.native_ssl.ssl.create_default_context") as mock_ctx, \
         patch.object(adapter, "_test_tls_version", side_effect=lambda host, port, ver: ver == ssl.TLSVersion.TLSv1_3 or ver == ssl.TLSVersion.TLSv1_2):

        mock_ssock = MagicMock()
        mock_ssock.getpeercert.return_value = mock_cert
        mock_ssock.cipher.return_value = ("ECDHE-RSA-AES128-GCM-SHA256", "TLSv1.3", 128)
        mock_ssock.version.return_value = "TLSv1.3"

        ctx_inst = MagicMock()
        ctx_inst.wrap_socket.return_value.__enter__.return_value = mock_ssock
        mock_ctx.return_value = ctx_inst

        res = adapter.assess("https://example.com", "example.com")
        assert res.category == "ssl_tls"
        assert res.status == AssessmentStatus.HEALTHY
        assert res.score >= 90.0
        assert res.raw_metadata["protocol_support"]["TLSv1.3"] is True
        assert res.raw_metadata["protocol_support"]["TLSv1.2"] is True


# --- Test OWASP ZAP Adapter & Authorization Guard ---

def test_zap_unauthorized_blocks_scan():
    from assessments.vulnerability.zap import OWASPZAPAdapter
    # When is_authorized is False, scanning must immediately abort with NOT_ASSESSED
    adapter = OWASPZAPAdapter(is_authorized=False)
    adapter.is_enabled = True

    res = adapter.assess("https://example.com", "example.com")
    assert res.category == "vulnerability"
    assert res.status == AssessmentStatus.NOT_ASSESSED
    assert "explicit authorization required" in res.error_message


def test_zap_authorized_parses_alerts():
    from assessments.vulnerability.zap import OWASPZAPAdapter
    adapter = OWASPZAPAdapter(is_authorized=True)
    adapter.is_enabled = True

    mock_alerts_resp = {
        "alertsByRisk": [
            {
                "High": [
                    {
                        "name": "Cross Site Scripting (Reflected)",
                        "risk": "High",
                        "url": "https://example.com/search",
                        "param": "q",
                        "evidence": "<script>alert(1)</script>",
                        "solution": "Sanitize and encode all input parameters.",
                    }
                ]
            },
            {
                "Medium": [
                    {
                        "name": "SQL Injection - SQLite",
                        "risk": "Medium",
                        "url": "https://example.com/items",
                        "param": "id",
                        "evidence": "1' OR '1'='1",
                        "solution": "Use parameterized prepared statements.",
                    }
                ]
            }
        ]
    }

    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = mock_alerts_resp

    with patch("assessments.vulnerability.zap.resilient_request", return_value=mock_resp):
        res = adapter.assess("https://example.com", "example.com")
        assert res.category == "vulnerability"
        assert res.status == AssessmentStatus.CRITICAL
        assert res.score == 25.0
        assert len(res.findings) == 2
        descriptions = [f.description for f in res.findings]
        assert any("Potential XSS Vulnerability" in d for d in descriptions)
        assert any("Potential SQL Injection" in d for d in descriptions)



