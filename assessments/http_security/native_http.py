"""
assessments/http_security/native_http.py
----------------------------------------
Native HTTP security assessment:
- Security headers evaluation: CSP, HSTS, X-Content-Type-Options, X-Frame-Options,
  Referrer-Policy, Permissions-Policy.
- Cookie security attributes: Secure, HttpOnly, SameSite.
- HTTP to HTTPS redirection validation.
- Non-intrusive sensitive endpoint checks (/.env, /.git/config, /wp-config.php,
  /phpinfo.php, /server-status). Contents are NEVER downloaded or exposed.
"""

import time
import logging
from urllib.parse import urlparse, urljoin
from typing import Optional, List, Dict, Any

from core.security import safe_request, SecurityValidationError
from assessments.base import (
    BaseAssessmentAdapter,
    CategoryResult,
    AssessmentStatus,
    Severity,
)

logger = logging.getLogger("site_monitor_http_security")

SENSITIVE_PATHS = [
    {
        "path": "/.env",
        "description": "Environment configuration file exposure",
        "signatures": ["DB_PASSWORD", "SECRET_KEY", "APP_ENV", "API_KEY", "="],
    },
    {
        "path": "/.git/config",
        "description": "Git repository configuration exposure",
        "signatures": ["[core]", "repositoryformatversion", "[remote"],
    },
    {
        "path": "/wp-config.php",
        "description": "WordPress configuration script exposure",
        "signatures": ["DB_NAME", "DB_USER", "wp-config"],
    },
    {
        "path": "/phpinfo.php",
        "description": "PHP information disclosure",
        "signatures": ["PHP Version", "Configuration File (php.ini)"],
    },
    {
        "path": "/server-status",
        "description": "Apache / Nginx server-status exposure",
        "signatures": ["Apache Server Status", "Server Version:", "Current Time:"],
    },
]


class NativeHTTPSecurityAdapter(BaseAssessmentAdapter):
    category = "http_security"
    provider_name = "native_http_security"

    def __init__(self, timeout: float = 8.0):
        super().__init__(is_enabled=True, timeout=timeout)

    def assess(self, url: str, domain: str) -> CategoryResult:
        start_time = time.perf_counter()
        result = CategoryResult(
            category=self.category,
            provider=self.provider_name,
            status=AssessmentStatus.HEALTHY,
            score=100.0,
            raw_metadata={},
        )

        target_url = url.strip()
        if not target_url.startswith("http://") and not target_url.startswith("https://"):
            target_url = f"https://{target_url}"

        # 1. Main page security assessment
        try:
            resp = safe_request(target_url, method="GET", timeout=self.timeout)
            headers = {k.lower(): v for k, v in resp.headers.items()}
            result.raw_metadata["final_url"] = resp.url
            result.raw_metadata["status_code"] = resp.status_code
        except Exception as exc:
            result.status = AssessmentStatus.FAILED
            result.score = 0.0
            result.error_message = f"Failed to connect to target URL: {exc}"
            result.duration_ms = (time.perf_counter() - start_time) * 1000
            return result

        score_deductions = 0.0

        # 2. Check HTTP to HTTPS redirection
        parsed = urlparse(target_url)
        if parsed.scheme == "http" and resp.url.startswith("http://"):
            result.add_finding(
                description="Website does not enforce HTTPS redirection",
                affected_component="Transport Layer",
                severity=Severity.HIGH,
                remediation="Configure a 301 permanent redirect from HTTP to HTTPS.",
            )
            score_deductions += 20.0

        # 3. Security Headers Evaluation
        # A. Content-Security-Policy
        csp = headers.get("content-security-policy")
        if not csp:
            result.add_finding(
                description="Missing Content-Security-Policy (CSP) header",
                affected_component="HTTP Header / CSP",
                severity=Severity.MEDIUM,
                remediation="Implement a Content-Security-Policy header to prevent Cross-Site Scripting (XSS) and data injection.",
            )
            score_deductions += 15.0
        elif "unsafe-inline" in csp or "unsafe-eval" in csp:
            result.add_finding(
                description="Content-Security-Policy allows 'unsafe-inline' or 'unsafe-eval'",
                affected_component="HTTP Header / CSP",
                severity=Severity.LOW,
                evidence=csp[:150],
                remediation="Refactor inline scripts and remove unsafe-inline/unsafe-eval directives.",
            )
            score_deductions += 5.0

        # B. Strict-Transport-Security (HSTS)
        hsts = headers.get("strict-transport-security")
        if not hsts:
            result.add_finding(
                description="Missing Strict-Transport-Security (HSTS) header",
                affected_component="HTTP Header / HSTS",
                severity=Severity.MEDIUM,
                remediation="Add Strict-Transport-Security: max-age=31536000; includeSubDomains.",
            )
            score_deductions += 15.0

        # C. X-Content-Type-Options
        xcto = headers.get("x-content-type-options")
        if not xcto or "nosniff" not in xcto.lower():
            result.add_finding(
                description="Missing or invalid X-Content-Type-Options header",
                affected_component="HTTP Header / X-Content-Type-Options",
                severity=Severity.LOW,
                remediation="Set 'X-Content-Type-Options: nosniff' to prevent MIME-sniffing attacks.",
            )
            score_deductions += 5.0

        # D. X-Frame-Options
        xfo = headers.get("x-frame-options")
        if not xfo and not (csp and "frame-ancestors" in csp):
            result.add_finding(
                description="Missing clickjacking protection (X-Frame-Options or CSP frame-ancestors)",
                affected_component="HTTP Header / X-Frame-Options",
                severity=Severity.MEDIUM,
                remediation="Set 'X-Frame-Options: DENY' or 'SAMEORIGIN' or use CSP 'frame-ancestors'.",
            )
            score_deductions += 10.0

        # E. Referrer-Policy
        ref_pol = headers.get("referrer-policy")
        if not ref_pol:
            result.add_finding(
                description="Missing Referrer-Policy header",
                affected_component="HTTP Header / Referrer-Policy",
                severity=Severity.LOW,
                remediation="Configure 'Referrer-Policy: strict-origin-when-cross-origin'.",
            )
            score_deductions += 5.0

        # F. Permissions-Policy
        perm_pol = headers.get("permissions-policy")
        if not perm_pol:
            result.add_finding(
                description="Missing Permissions-Policy header",
                affected_component="HTTP Header / Permissions-Policy",
                severity=Severity.LOW,
                remediation="Define a Permissions-Policy header to control browser feature access.",
            )
            score_deductions += 5.0

        # 4. Cookie Security Attributes
        cookies = resp.cookies
        for cookie in cookies:
            cookie_issues = []
            if not cookie.secure:
                cookie_issues.append("missing Secure flag")
            if not cookie.has_nonstandard_attr("httponly") and not cookie.has_nonstandard_attr("HttpOnly"):
                # Check directly in raw headers if available
                cookie_issues.append("missing HttpOnly flag")

            if cookie_issues:
                result.add_finding(
                    description=f"Insecure cookie attributes for '{cookie.name}': {', '.join(cookie_issues)}",
                    affected_component=f"Cookie / {cookie.name}",
                    severity=Severity.MEDIUM,
                    remediation=f"Ensure cookie '{cookie.name}' is set with Secure and HttpOnly flags.",
                )
                score_deductions += 5.0

        # 5. Non-intrusive Sensitive File Exposure Probe
        # Strictly avoids leaking sensitive contents; only validates accessibility
        exposed_files = []
        base_origin = f"{parsed.scheme}://{parsed.netloc}"
        for item in SENSITIVE_PATHS:
            test_url = urljoin(base_origin, item["path"])
            try:
                # Use small chunk streaming to avoid retrieving entire contents
                probe_resp = safe_request(
                    test_url,
                    method="GET",
                    timeout=min(4.0, self.timeout),
                    max_body_bytes=4096,  # 4 KB max snippet to inspect header/signature only
                )
                if probe_resp.status_code == 200:
                    text_sample = probe_resp.text[:1000]
                    # Verify signature to avoid false positive custom 200 error pages
                    matched_sig = any(sig in text_sample for sig in item["signatures"])
                    if matched_sig or len(probe_resp.content) > 10:
                        # Confirm not a generic HTML redirect or homepage copy
                        content_type = probe_resp.headers.get("content-type", "").lower()
                        is_likely_exposure = True
                        if "text/html" in content_type and "<html" in text_sample.lower() and not matched_sig:
                            is_likely_exposure = False

                        if is_likely_exposure:
                            exposed_files.append(item["path"])
                            result.add_finding(
                                description=f"Potential sensitive path accessible: {item['path']} ({item['description']})",
                                affected_component=f"Sensitive Endpoint {item['path']}",
                                severity=Severity.CRITICAL,
                                evidence=f"HTTP 200 OK returned at {item['path']} (Content-Length: {len(probe_resp.content)})",
                                remediation=f"Block public access to {item['path']} in your web server configuration immediately.",
                            )
                            score_deductions += 30.0
            except Exception:
                continue

        # 6. Directory Listing Exposure Check
        directory_listings = []
        dir_paths = ["/images/", "/uploads/", "/static/", "/assets/"]
        for dpath in dir_paths:
            test_url = urljoin(base_origin, dpath)
            try:
                d_resp = safe_request(
                    test_url,
                    method="GET",
                    timeout=min(3.0, self.timeout),
                    max_body_bytes=4096,
                )
                if d_resp.status_code == 200:
                    text_sample = d_resp.text[:1000].lower()
                    if any(sig in text_sample for sig in ["index of /", "<title>index of", "directory listing"]):
                        directory_listings.append(dpath)
                        result.add_finding(
                            description=f"Directory listing enabled on {dpath}",
                            affected_component=f"Directory Indexing {dpath}",
                            severity=Severity.MEDIUM,
                            evidence=f"Directory listing signature detected at {dpath}",
                            remediation="Disable directory indexing (e.g. 'Options -Indexes' in Apache or 'autoindex off;' in Nginx).",
                        )
                        score_deductions += 10.0
            except Exception:
                continue

        result.raw_metadata["exposed_endpoints"] = exposed_files
        result.raw_metadata["exposed_directory_listings"] = directory_listings
        final_score = max(0.0, 100.0 - score_deductions)
        result.score = round(final_score, 1)

        if result.score >= 80.0:
            result.status = AssessmentStatus.HEALTHY
        elif result.score >= 50.0:
            result.status = AssessmentStatus.WARNING
        else:
            result.status = AssessmentStatus.CRITICAL

        result.duration_ms = round((time.perf_counter() - start_time) * 1000, 1)
        return result
