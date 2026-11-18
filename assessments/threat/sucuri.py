"""
assessments/threat/sucuri.py
----------------------------
Sucuri SiteCheck API provider adapter:
- Website malware detection
- Multi-engine blacklist verification (Google, McAfee, Norton, ESET, etc.)
- Website defacement detection
- Outdated software/CMS warnings
- Resilient client integration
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

logger = logging.getLogger("site_monitor_sucuri")


class SucuriSiteCheckAdapter(BaseAssessmentAdapter):
    category = "malware_reputation"
    provider_name = "sucuri"
    API_URL = "https://sitecheck.sucuri.net/api/v3/"

    def __init__(self, timeout: float = 15.0):
        super().__init__(is_enabled=config.SUCURI_ENABLED, timeout=timeout)

    def assess(self, url: str, domain: str) -> CategoryResult:
        start_time = time.perf_counter()
        result = CategoryResult(
            category=self.category,
            provider=self.provider_name,
            status=AssessmentStatus.NOT_ASSESSED,
            raw_metadata={},
        )

        if not self.is_enabled:
            result.error_message = "Sucuri SiteCheck is disabled (optional provider)."
            result.duration_ms = (time.perf_counter() - start_time) * 1000
            return result

        clean_domain = domain.strip().lower()
        if "://" in clean_domain:
            clean_domain = urlparse(clean_domain).hostname or clean_domain
        clean_domain = clean_domain.split("/")[0].strip()

        try:
            params = {"scan": clean_domain}
            resp = resilient_request(
                "GET",
                self.API_URL,
                provider="sucuri",
                params=params,
                headers={"User-Agent": "Mozilla/5.0 (compatible; SiteMonitorBot/2.0)"},
                timeout=self.timeout
            )

            if resp.status_code != 200:
                result.status = AssessmentStatus.FAILED
                result.error_message = f"Sucuri SiteCheck HTTP {resp.status_code}"
                result.duration_ms = (time.perf_counter() - start_time) * 1000
                return result

            data = resp.json()
            warnings = data.get("warnings", {})
            blacklists = data.get("blacklists", [])
            blacklisted_vendors = [b.get("vendor") for b in blacklists if b.get("blacklisted", False)]

            has_malware = bool(warnings.get("scan_failed")) or bool(data.get("malware"))
            has_blacklist = len(blacklisted_vendors) > 0

            result.raw_metadata = {
                "blacklisted_vendors": blacklisted_vendors,
                "warnings": warnings,
                "details": data.get("details", {}),
            }

            if has_malware or has_blacklist:
                result.status = AssessmentStatus.CRITICAL
                result.score = 0.0
                result.raw_metadata["verdict"] = "malicious"
                if has_blacklist:
                    result.add_finding(
                        description=f"Domain blacklisted by security vendors: {', '.join(blacklisted_vendors)}",
                        affected_component="Domain Blacklist Status",
                        severity=Severity.CRITICAL,
                        remediation="Identify and remediate security issues, then request delisting from affected vendors.",
                    )
                if has_malware:
                    result.add_finding(
                        description="Sucuri detected active malware or malicious code signatures",
                        affected_component="Website Files / Scripts",
                        severity=Severity.CRITICAL,
                        remediation="Perform an in-depth server-side malware scan and clean compromised files.",
                    )
            elif warnings:
                result.status = AssessmentStatus.WARNING
                result.score = 60.0
                result.raw_metadata["verdict"] = "suspicious"
                for warn_key, warn_val in warnings.items():
                    if warn_key == "site_issue":
                        remediation = (
                            "Restore or remove the affected pages, update broken internal links, "
                            "and add appropriate redirects or a custom 404 response."
                        )
                    else:
                        remediation = "Review the Sucuri warning and remediate the affected website configuration or content."
                    result.add_finding(
                        description=f"Sucuri Warning: {warn_key}",
                        affected_component="Website Security Posture",
                        severity=Severity.MEDIUM,
                        evidence=str(warn_val),
                        remediation=remediation,
                    )
            else:
                result.status = AssessmentStatus.HEALTHY
                result.score = 100.0
                result.raw_metadata["verdict"] = "clean"
                result.evidence = "Sucuri SiteCheck reported no malware or blacklisting."

        except Exception as exc:
            result.status = AssessmentStatus.FAILED
            result.error_message = f"Sucuri SiteCheck failed: {exc}"

        result.duration_ms = round((time.perf_counter() - start_time) * 1000, 1)
        return result
