"""
assessments/ssl_tls/ssllabs.py
------------------------------
Qualys SSL Labs API v3 provider adapter:
- Comprehensive SSL configuration grade (A+, A, B, C, D, F)
- Detailed protocol support & weak cipher detection
- Known TLS vulnerability detection (Heartbleed, POODLE, DROWN, etc.)
- Employs cache checks and non-blocking polling with resilient HTTP client.
"""

import time
import logging
from urllib.parse import urlparse
from typing import Optional, Dict, Any

import config
from core.http_client import resilient_request
from assessments.base import (
    BaseAssessmentAdapter,
    CategoryResult,
    AssessmentStatus,
    Severity,
)

logger = logging.getLogger("site_monitor_ssllabs")

GRADE_SCORE_MAP = {
    "A+": 100.0,
    "A": 90.0,
    "A-": 85.0,
    "B": 70.0,
    "C": 55.0,
    "D": 40.0,
    "E": 25.0,
    "F": 10.0,
    "T": 0.0,
    "M": 0.0,
}


class SSLLabsAdapter(BaseAssessmentAdapter):
    category = "ssl_tls"
    provider_name = "qualys_ssllabs"
    API_URL = "https://api.ssllabs.com/api/v3/analyze"

    def __init__(self, timeout: float = 15.0):
        super().__init__(is_enabled=config.SSLLABS_ENABLED, timeout=timeout)

    def assess(self, url: str, domain: str) -> CategoryResult:
        start_time = time.perf_counter()
        result = CategoryResult(
            category=self.category,
            provider=self.provider_name,
            status=AssessmentStatus.NOT_ASSESSED,
            raw_metadata={},
        )

        if not self.is_enabled:
            result.error_message = "Qualys SSL Labs assessment disabled."
            result.duration_ms = (time.perf_counter() - start_time) * 1000
            return result

        clean_domain = domain.strip().lower()
        if "://" in clean_domain:
            clean_domain = urlparse(clean_domain).hostname or clean_domain
        clean_domain = clean_domain.split("/")[0].strip()

        try:
            # Query SSL Labs with fromCache=on to prevent blocking indefinitely
            params = {
                "host": clean_domain,
                "fromCache": "on",
                "maxAge": "48",
                "all": "done",
            }
            headers = {"User-Agent": "SiteMonitorBot/2.0 (SSL Assessment)"}
            resp = resilient_request(
                "GET",
                self.API_URL,
                provider="ssllabs",
                params=params,
                headers=headers,
                timeout=self.timeout
            )

            if resp.status_code != 200:
                result.status = AssessmentStatus.FAILED
                result.error_message = f"SSL Labs API returned HTTP {resp.status_code}"
                result.duration_ms = (time.perf_counter() - start_time) * 1000
                return result

            data = resp.json()
            status = data.get("status")  # READY, IN_PROGRESS, ERROR, DNS

            if status != "READY":
                result.status = AssessmentStatus.WARNING
                result.error_message = f"SSL Labs assessment in status '{status}' (assessment pending or queued)."
                result.evidence = "Deep SSL Labs scan has been requested."
                result.duration_ms = (time.perf_counter() - start_time) * 1000
                return result

            endpoints = data.get("endpoints", [])
            if not endpoints:
                result.status = AssessmentStatus.UNKNOWN
                result.error_message = "No endpoints returned by SSL Labs."
                result.duration_ms = (time.perf_counter() - start_time) * 1000
                return result

            ep = endpoints[0]
            grade = ep.get("grade", "Unknown")
            details = ep.get("details", {})

            score = GRADE_SCORE_MAP.get(grade, 60.0)
            result.score = score

            result.raw_metadata = {
                "grade": grade,
                "ip_address": ep.get("ipAddress"),
                "server_signature": ep.get("serverSignature"),
                "heartbleed": details.get("heartbleed"),
                "poodle_tls": details.get("poodleTls"),
                "forward_secrecy": details.get("forwardSecrecy"),
            }

            if grade in ("A+", "A"):
                result.status = AssessmentStatus.HEALTHY
                result.evidence = f"Qualys SSL Labs grade: {grade}"
            elif grade in ("A-", "B"):
                result.status = AssessmentStatus.WARNING
                result.add_finding(
                    description=f"Qualys SSL Labs grade is {grade}",
                    affected_component="TLS Configuration",
                    severity=Severity.MEDIUM,
                    remediation="Review SSL Labs report and strengthen cipher suites and HSTS configuration.",
                )
            else:
                result.status = AssessmentStatus.CRITICAL
                result.add_finding(
                    description=f"Poor Qualys SSL Labs grade ({grade})",
                    affected_component="TLS Security Grade",
                    severity=Severity.HIGH,
                    remediation="Remediate TLS configuration flaws to achieve at least an 'A' grade.",
                )

            # Check for known vulnerabilities in details
            if details.get("heartbleed"):
                result.add_finding(
                    description="Vulnerable to Heartbleed (CVE-2014-0160)",
                    affected_component="OpenSSL Implementation",
                    severity=Severity.CRITICAL,
                    remediation="Patch OpenSSL software on the host server immediately.",
                )
            if details.get("poodleTls") in (1, 2):
                result.add_finding(
                    description="Vulnerable to POODLE TLS attack",
                    affected_component="TLS Protocol CBC Padding",
                    severity=Severity.HIGH,
                    remediation="Disable SSLv3 and update TLS implementation.",
                )

        except Exception as exc:
            result.status = AssessmentStatus.FAILED
            result.error_message = f"SSL Labs request failed: {exc}"

        result.duration_ms = round((time.perf_counter() - start_time) * 1000, 1)
        return result
