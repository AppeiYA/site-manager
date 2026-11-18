"""
assessments/threat/virustotal.py
--------------------------------
VirusTotal API v3 threat intelligence adapter:
- Domain and URL reputation
- Security vendor malicious & suspicious detection counts
- Blacklist categorization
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

logger = logging.getLogger("site_monitor_virustotal")


class VirusTotalAdapter(BaseAssessmentAdapter):
    category = "malware_reputation"
    provider_name = "virustotal"
    API_URL = "https://www.virustotal.com/api/v3/domains/{domain}"

    def __init__(self, api_key: Optional[str] = None, timeout: float = 10.0):
        self.api_key = api_key if api_key is not None else config.VIRUSTOTAL_API_KEY
        super().__init__(is_enabled=bool(self.api_key), timeout=timeout)

    def assess(self, url: str, domain: str) -> CategoryResult:
        start_time = time.perf_counter()
        result = CategoryResult(
            category=self.category,
            provider=self.provider_name,
            status=AssessmentStatus.NOT_ASSESSED,
            raw_metadata={},
        )

        if not self.is_enabled or not self.api_key:
            result.error_message = "VirusTotal API key not configured."
            result.duration_ms = (time.perf_counter() - start_time) * 1000
            return result

        clean_domain = domain.strip().lower()
        if "://" in clean_domain:
            clean_domain = urlparse(clean_domain).hostname or clean_domain
        clean_domain = clean_domain.split("/")[0].strip()

        try:
            headers = {"x-apikey": self.api_key}
            endpoint = self.API_URL.format(domain=clean_domain)
            resp = resilient_request(
                "GET",
                endpoint,
                provider="virustotal",
                headers=headers,
                timeout=self.timeout
            )

            if resp.status_code == 401 or resp.status_code == 403:
                result.status = AssessmentStatus.FAILED
                result.error_message = "VirusTotal authentication error: invalid API key or quota exceeded."
                result.duration_ms = (time.perf_counter() - start_time) * 1000
                return result

            if resp.status_code == 404:
                result.status = AssessmentStatus.UNKNOWN
                result.error_message = f"Domain {clean_domain} not yet cataloged by VirusTotal."
                result.raw_metadata["verdict"] = "unknown"
                result.duration_ms = (time.perf_counter() - start_time) * 1000
                return result

            if resp.status_code != 200:
                result.status = AssessmentStatus.FAILED
                result.error_message = f"VirusTotal API HTTP {resp.status_code}: {resp.text[:200]}"
                result.duration_ms = (time.perf_counter() - start_time) * 1000
                return result

            data = resp.json().get("data", {})
            attr = data.get("attributes", {})
            stats = attr.get("last_analysis_stats", {})
            malicious_count = stats.get("malicious", 0)
            suspicious_count = stats.get("suspicious", 0)
            harmless_count = stats.get("harmless", 0)
            reputation = attr.get("reputation", 0)

            result.raw_metadata = {
                "malicious_count": malicious_count,
                "suspicious_count": suspicious_count,
                "harmless_count": harmless_count,
                "reputation": reputation,
                "categories": attr.get("categories", {}),
            }

            if malicious_count > 0:
                result.status = AssessmentStatus.CRITICAL
                result.score = 0.0
                result.raw_metadata["verdict"] = "malicious"
                result.add_finding(
                    description=f"{malicious_count} security vendors flagged domain as malicious",
                    affected_component="VirusTotal Domain Reputation",
                    severity=Severity.CRITICAL,
                    evidence=f"Stats: {stats}, Reputation score: {reputation}",
                    remediation="Audit server files, database, and outbound connections for compromises and request review.",
                )
            elif suspicious_count > 0:
                result.status = AssessmentStatus.WARNING
                result.score = 50.0
                result.raw_metadata["verdict"] = "suspicious"
                result.add_finding(
                    description=f"{suspicious_count} security vendors flagged domain as suspicious",
                    affected_component="VirusTotal Domain Reputation",
                    severity=Severity.HIGH,
                    evidence=f"Stats: {stats}",
                    remediation="Review recent code changes, external scripts, and redirects.",
                )
            else:
                result.status = AssessmentStatus.HEALTHY
                result.score = 100.0
                result.raw_metadata["verdict"] = "clean"
                result.evidence = f"No threat detections across {harmless_count} vendor reports."

        except Exception as exc:
            result.status = AssessmentStatus.FAILED
            result.error_message = f"VirusTotal request failed: {exc}"

        result.duration_ms = round((time.perf_counter() - start_time) * 1000, 1)
        return result
