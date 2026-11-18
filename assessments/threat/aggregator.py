"""
assessments/threat/aggregator.py
--------------------------------
Multi-engine Threat & Reputation Aggregator:
Orchestrates VirusTotal (primary) along with optional urlscan.io and
Sucuri SiteCheck.
Synthesizes findings into a unified verdict:
- MALICIOUS (any engine reports confirmed threat)
- SUSPICIOUS (heuristics or vendor flags indicate risk)
- CLEAN (assessed by at least one engine with zero detections; annotated with disclaimer)
- FAILED (all attempted engines failed)
- NOT_ASSESSED (no threat engines configured or enabled)
"""

import time
from typing import List, Optional

from assessments.base import (
    BaseAssessmentAdapter,
    CategoryResult,
    AssessmentStatus,
    Severity,
)
from assessments.threat.virustotal import VirusTotalAdapter
from assessments.threat.urlscan import UrlscanAdapter
from assessments.threat.sucuri import SucuriSiteCheckAdapter


class ThreatIntelligenceAggregator(BaseAssessmentAdapter):
    category = "malware_reputation"
    provider_name = "threat_intel_aggregator"

    def __init__(self):
        super().__init__(is_enabled=True)
        self.adapters: List[BaseAssessmentAdapter] = [
            VirusTotalAdapter(),
            UrlscanAdapter(),
            SucuriSiteCheckAdapter(),
        ]

    def assess(self, url: str, domain: str) -> CategoryResult:
        start_time = time.perf_counter()
        results: List[CategoryResult] = []

        for adapter in self.adapters:
            if adapter.is_enabled:
                results.append(adapter.assess(url, domain))

        if not results or all(r.status == AssessmentStatus.NOT_ASSESSED for r in results):
            return CategoryResult(
                category=self.category,
                provider=self.provider_name,
                status=AssessmentStatus.NOT_ASSESSED,
                error_message="No threat intelligence providers configured.",
                duration_ms=(time.perf_counter() - start_time) * 1000,
            )

        # Classify overall status
        has_malicious = any(r.status == AssessmentStatus.CRITICAL or r.raw_metadata.get("verdict") == "malicious" for r in results)
        has_suspicious = any(r.status == AssessmentStatus.WARNING or r.raw_metadata.get("verdict") == "suspicious" for r in results)
        all_failed = all(r.status == AssessmentStatus.FAILED for r in results)
        successful_evals = [r for r in results if r.status in (AssessmentStatus.HEALTHY, AssessmentStatus.WARNING, AssessmentStatus.CRITICAL)]

        overall = CategoryResult(
            category=self.category,
            provider=self.provider_name,
            raw_metadata={"engine_count": len(results), "engines": {}},
        )

        for r in results:
            overall.raw_metadata["engines"][r.provider] = {
                "status": r.status,
                "score": r.score,
                "error": r.error_message,
                "verdict": r.raw_metadata.get("verdict"),
            }
            overall.findings.extend(r.findings)

        if has_malicious:
            overall.status = AssessmentStatus.CRITICAL
            overall.score = 0.0
            overall.evidence = "Confirmed malicious threat detections across external threat intelligence providers."
        elif has_suspicious:
            overall.status = AssessmentStatus.WARNING
            overall.score = 50.0
            overall.evidence = "Suspicious activity or low-confidence risk flags detected."
        elif all_failed:
            overall.status = AssessmentStatus.FAILED
            overall.score = None
            overall.error_message = "All attempted threat intelligence scanners failed to return results."
        elif successful_evals:
            overall.status = AssessmentStatus.HEALTHY
            overall.score = 100.0
            overall.evidence = (
                f"No threats detected across {len(successful_evals)} active external provider(s). "
                "Notice: Remote reputation checks cannot guarantee the absence of undisclosed server-side malware."
            )
        else:
            overall.status = AssessmentStatus.UNKNOWN
            overall.score = None

        overall.duration_ms = round((time.perf_counter() - start_time) * 1000, 1)
        return overall
