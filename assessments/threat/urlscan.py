"""
assessments/threat/urlscan.py
-----------------------------
urlscan.io API provider adapter:
- Browser-based website inspection data
- Malicious & suspicious verdicts
- Malicious redirects & external resource flags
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

logger = logging.getLogger("site_monitor_urlscan")


class UrlscanAdapter(BaseAssessmentAdapter):
    category = "malware_reputation"
    provider_name = "urlscan"
    API_URL = "https://urlscan.io/api/v1/search/"

    def __init__(self, api_key: Optional[str] = None, timeout: float = 10.0):
        self.api_key = api_key if api_key is not None else config.URLSCAN_API_KEY
        # Optional provider: enabled if API key is provided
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
            result.error_message = "urlscan.io integration is not configured (optional provider)."
            result.duration_ms = (time.perf_counter() - start_time) * 1000
            return result

        clean_domain = domain.strip().lower()
        if "://" in clean_domain:
            clean_domain = urlparse(clean_domain).hostname or clean_domain
        clean_domain = clean_domain.split("/")[0].strip()

        headers = {"API-Key": self.api_key}

        try:
            params = {"q": f"page.domain:{clean_domain}", "size": 1}
            resp = resilient_request(
                "GET",
                self.API_URL,
                provider="urlscan",
                params=params,
                headers=headers,
                timeout=self.timeout
            )

            if resp.status_code == 401 or resp.status_code == 403:
                result.status = AssessmentStatus.FAILED
                result.error_message = "urlscan.io API key invalid or unauthorized."
                result.duration_ms = (time.perf_counter() - start_time) * 1000
                return result

            if resp.status_code != 200:
                result.status = AssessmentStatus.FAILED
                result.error_message = f"urlscan.io API returned HTTP {resp.status_code}"
                result.duration_ms = (time.perf_counter() - start_time) * 1000
                return result

            data = resp.json()
            results_list = data.get("results", [])
            if not results_list:
                result.status = AssessmentStatus.UNKNOWN
                result.raw_metadata["verdict"] = "not_indexed"
                result.evidence = "Domain has no prior scan on urlscan.io."
                result.duration_ms = (time.perf_counter() - start_time) * 1000
                return result

            latest = results_list[0]
            verdicts = latest.get("verdicts", {})
            overall = verdicts.get("overall", {})
            urlscan_verdict = verdicts.get("urlscan", {})

            is_malicious = overall.get("malicious", False) or urlscan_verdict.get("malicious", False)
            score = overall.get("score", 0)
            categories = overall.get("categories", [])

            result.raw_metadata = {
                "scan_id": latest.get("_id"),
                "is_malicious": is_malicious,
                "score": score,
                "categories": categories,
                "screenshot": latest.get("screenshot"),
            }

            if is_malicious:
                result.status = AssessmentStatus.CRITICAL
                result.score = 0.0
                result.raw_metadata["verdict"] = "malicious"
                result.add_finding(
                    description=f"urlscan.io verdict is MALICIOUS ({', '.join(categories)})",
                    affected_component="urlscan.io Verdict",
                    severity=Severity.CRITICAL,
                    evidence=f"Threat score: {score}, Categories: {categories}",
                    remediation="Inspect browser DOM, third-party script tags, and outbound network traffic.",
                )
            elif score > 0:
                result.status = AssessmentStatus.WARNING
                result.score = 50.0
                result.raw_metadata["verdict"] = "suspicious"
                result.add_finding(
                    description="urlscan.io detected suspicious behavior or resources",
                    affected_component="urlscan.io Inspection",
                    severity=Severity.MEDIUM,
                    evidence=f"Score: {score}",
                )
            else:
                result.status = AssessmentStatus.HEALTHY
                result.score = 100.0
                result.raw_metadata["verdict"] = "clean"
                result.evidence = "urlscan.io reported clean behavior in recent browser scan."

        except Exception as exc:
            result.status = AssessmentStatus.FAILED
            result.error_message = f"urlscan request failed: {exc}"

        result.duration_ms = round((time.perf_counter() - start_time) * 1000, 1)
        return result
