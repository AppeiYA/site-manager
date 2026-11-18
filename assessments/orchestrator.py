"""
assessments/orchestrator.py
---------------------------
Core orchestration engine that executes independent assessments concurrently,
aggregates findings, handles SSRF validation, and generates unified health reports.

Final provider stack:
- Native DNS, HTTP security, TLS, and technology fingerprinting.
- UptimeRobot for availability.
- Google PageSpeed Insights for performance / Core Web Vitals.
- VirusTotal for reputation, with optional urlscan.io and Sucuri SiteCheck.
- Qualys SSL Labs for deep TLS configuration assessment.
- OWASP ZAP as an explicitly authorized, opt-in vulnerability scanner.

Optional providers degrade gracefully to ``not_assessed`` and never penalize
otherwise healthy sites.
"""

import logging
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, Any

from core.security import validate_target_url, SecurityValidationError
from assessments.base import CategoryResult, AssessmentStatus, Severity
from assessments.scoring import (
    calculate_overall_assessment,
    combine_security_results,
    OverallAssessmentReport,
)

# Native & primary providers
from assessments.dns.native_dns import NativeDNSAdapter
from assessments.http_security.native_http import NativeHTTPSecurityAdapter
from assessments.ssl_tls.native_ssl import NativeSSLAdapter
from assessments.availability.uptimerobot import UptimeRobotAdapter
from assessments.performance.pagespeed import PageSpeedAdapter
from assessments.threat.aggregator import ThreatIntelligenceAggregator
from assessments.tech.native_tech import NativeTechnologyAdapter

# Optional providers
from assessments.ssl_tls.ssllabs import SSLLabsAdapter
from assessments.vulnerability.zap import OWASPZAPAdapter

logger = logging.getLogger("site_monitor_orchestrator")

_USABLE_STATUSES = {
    AssessmentStatus.HEALTHY,
    AssessmentStatus.WARNING,
    AssessmentStatus.CRITICAL,
}


class AssessmentOrchestrator:
    """
    Coordinates multi-category website health, performance, and security checks.
    """

    def __init__(self, max_category_workers: int = 6):
        self.max_category_workers = max_category_workers
        self.native_dns = NativeDNSAdapter()
        self.http_sec = NativeHTTPSecurityAdapter()
        self.native_ssl = NativeSSLAdapter()
        self.ssl_labs = SSLLabsAdapter()
        self.uptimerobot = UptimeRobotAdapter()
        self.pagespeed = PageSpeedAdapter()
        self.threat_intel = ThreatIntelligenceAggregator()
        self.native_tech = NativeTechnologyAdapter()
        self.zap = OWASPZAPAdapter()

    def _assess_ssl(self, url: str, domain: str) -> CategoryResult:
        """Combine native certificate checks with Qualys SSL Labs when enabled."""
        native = self.native_ssl.assess(url, domain)
        if not self.ssl_labs.is_enabled:
            return native

        labs = self.ssl_labs.assess(url, domain)
        native.raw_metadata["qualys_ssllabs"] = {
            "status": labs.status.value,
            "score": labs.score,
            "grade": labs.raw_metadata.get("grade"),
            "error": labs.error_message,
            "evidence": labs.evidence,
        }

        # Deep external findings (Heartbleed, POODLE, grading) are valuable even
        # when the scan is still queued, so always carry them into the report.
        native.findings.extend(labs.findings)

        if labs.status in _USABLE_STATUSES and labs.score is not None:
            native_score = native.score if native.score is not None else labs.score
            # Native checks cover certificate validity/expiry; SSL Labs covers
            # configuration depth. Weight both without letting one hide the other.
            native.score = round((float(native_score) * 0.6) + (float(labs.score) * 0.4), 1)
            if labs.status == AssessmentStatus.CRITICAL or native.status == AssessmentStatus.CRITICAL:
                native.status = AssessmentStatus.CRITICAL
            elif labs.status == AssessmentStatus.WARNING or native.status == AssessmentStatus.WARNING:
                native.status = AssessmentStatus.WARNING
            elif native.score >= 80.0:
                native.status = AssessmentStatus.HEALTHY
            elif native.score >= 50.0:
                native.status = AssessmentStatus.WARNING
            else:
                native.status = AssessmentStatus.CRITICAL

        return native

    def assess_site(self, site: Dict[str, Any]) -> OverallAssessmentReport:
        """
        Run all assessment categories for a single monitored website.
        """
        site_name = site.get("name", "Unknown Site")
        raw_url = site.get("url", "")
        domain = site.get("domain", "")

        # 1. URL validation & SSRF protection
        try:
            valid_url = validate_target_url(raw_url)
        except SecurityValidationError as exc:
            logger.warning("SSRF/URL validation failed for %s (%s): %s", site_name, raw_url, exc)
            cat_results = {
                "security": CategoryResult(
                    category="security",
                    provider="ssrf_guard",
                    status=AssessmentStatus.CRITICAL,
                    score=0.0,
                    error_message=f"SSRF Protection Blocked Request: {exc}",
                )
            }
            cat_results["security"].add_finding(
                description=f"Invalid or restricted target URL: {exc}",
                affected_component="SSRF Protection Gate",
                severity=Severity.CRITICAL,
                remediation="Ensure the URL does not resolve to private subnets, loopback, or cloud metadata endpoints.",
            )
            return calculate_overall_assessment(raw_url, domain, site_name, cat_results)

        # 2. Execute assessment tasks
        category_tasks = {
            "dns": lambda: self.native_dns.assess(valid_url, domain),
            "http_security": lambda: self.http_sec.assess(valid_url, domain),
            "ssl_tls": lambda: self._assess_ssl(valid_url, domain),
            "availability": lambda: self.uptimerobot.assess(valid_url, domain),
            "performance": lambda: self.pagespeed.assess(valid_url, domain),
            "malware_reputation": lambda: self.threat_intel.assess(valid_url, domain),
            "technology": lambda: self.native_tech.assess(valid_url, domain),
            "vulnerability": lambda: self.zap.assess(valid_url, domain),
        }

        category_results: Dict[str, CategoryResult] = {}

        # Concurrently evaluate independent categories
        with ThreadPoolExecutor(max_workers=self.max_category_workers) as executor:
            future_to_cat = {
                executor.submit(func): cat_name
                for cat_name, func in category_tasks.items()
            }

            for future in as_completed(future_to_cat):
                cat_name = future_to_cat[future]
                try:
                    res = future.result()
                    category_results[cat_name] = res
                except Exception as exc:
                    logger.error("Category %s failed for %s: %s", cat_name, site_name, exc)
                    category_results[cat_name] = CategoryResult(
                        category=cat_name,
                        provider="orchestrator",
                        status=AssessmentStatus.FAILED,
                        error_message=f"Unhandled category exception: {exc}",
                    )

        # 3. Combine HTTP security + vulnerability into one weighted category
        combined_security = combine_security_results(category_results)
        if combined_security is not None:
            category_results["security"] = combined_security

        # 4. Combine scores & aggregate findings
        report = calculate_overall_assessment(valid_url, domain, site_name, category_results)
        return report
