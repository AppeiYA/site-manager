"""
assessments/performance/pagespeed.py
------------------------------------
Google PageSpeed Insights API provider adapter:
- Lighthouse Performance score
- Core Web Vitals: LCP, FCP, CLS, TBT, Speed Index, TTFB
- Total page byte weight & request count
- Diagnostic recommendations
- Resilient client integration
"""

import time
import logging
from typing import Optional, Dict, Any

import config
from core.http_client import resilient_request
from assessments.base import (
    BaseAssessmentAdapter,
    CategoryResult,
    AssessmentStatus,
    Severity,
)

logger = logging.getLogger("site_monitor_pagespeed")


class PageSpeedAdapter(BaseAssessmentAdapter):
    category = "performance"
    provider_name = "google_pagespeed"
    API_URL = "https://www.googleapis.com/pagespeedonline/v5/runPagespeed"

    def __init__(self, api_key: Optional[str] = None, timeout: float = 30.0):
        self.api_key = api_key if api_key is not None else config.PAGESPEED_API_KEY
        super().__init__(is_enabled=True, timeout=timeout)

    def assess(self, url: str, domain: str) -> CategoryResult:
        start_time = time.perf_counter()
        result = CategoryResult(
            category=self.category,
            provider=self.provider_name,
            status=AssessmentStatus.NOT_ASSESSED,
            raw_metadata={},
        )

        params: Dict[str, Any] = {
            "url": url,
            "category": "performance",
            "strategy": "mobile",
        }
        if self.api_key:
            params["key"] = self.api_key

        try:
            resp = resilient_request(
                "GET",
                self.API_URL,
                provider="pagespeed",
                params=params,
                timeout=self.timeout
            )
            if resp.status_code == 401 or resp.status_code == 403:
                result.status = AssessmentStatus.FAILED
                result.error_message = "Google PageSpeed API quota exceeded or invalid API key."
                result.duration_ms = (time.perf_counter() - start_time) * 1000
                return result

            if resp.status_code != 200:
                result.status = AssessmentStatus.FAILED
                result.error_message = f"PageSpeed API returned HTTP {resp.status_code}: {resp.text[:200]}"
                result.duration_ms = (time.perf_counter() - start_time) * 1000
                return result

            data = resp.json()
            lh = data.get("lighthouseResult", {})
            categories = lh.get("categories", {})
            perf_cat = categories.get("performance", {})
            raw_score = perf_cat.get("score")  # 0.0 to 1.0
            score = round(raw_score * 100.0, 1) if raw_score is not None else 0.0
            result.score = score

            audits = lh.get("audits", {})

            # Extract Core Web Vitals & key metrics
            fcp = audits.get("first-contentful-paint", {}).get("displayValue")
            lcp = audits.get("largest-contentful-paint", {}).get("displayValue")
            cls_val = audits.get("cumulative-layout-shift", {}).get("displayValue")
            tbt = audits.get("total-blocking-time", {}).get("displayValue")
            si = audits.get("speed-index", {}).get("displayValue")
            ttfb = audits.get("server-response-time", {}).get("displayValue")

            # Page size & network requests
            network_requests = audits.get("network-requests", {}).get("details", {}).get("items", [])
            total_requests = len(network_requests)
            total_bytes = audits.get("total-byte-weight", {}).get("numericValue", 0)

            # Extract Lighthouse screenshot (data:image/... base64 URL) if present
            screenshot_data_url = (
                audits.get("final-screenshot", {}).get("details", {}).get("data")
            )
            if not screenshot_data_url:
                thumbs = audits.get("screenshot-thumbnails", {}).get("details", {}).get("items", [])
                if thumbs and isinstance(thumbs[-1], dict):
                    screenshot_data_url = thumbs[-1].get("data")
            if screenshot_data_url and not str(screenshot_data_url).startswith("data:image/"):
                screenshot_data_url = None

            result.raw_metadata = {
                "performance_score": score,
                "first_contentful_paint": fcp,
                "largest_contentful_paint": lcp,
                "cumulative_layout_shift": cls_val,
                "total_blocking_time": tbt,
                "speed_index": si,
                "time_to_first_byte": ttfb,
                "total_requests": total_requests,
                "total_bytes": total_bytes,
                "total_kb": round(total_bytes / 1024, 1) if total_bytes else None,
            }
            if screenshot_data_url:
                result.raw_metadata["screenshot_data_url"] = screenshot_data_url

            # Evaluation & findings
            if score >= 90.0:
                result.status = AssessmentStatus.HEALTHY
            elif score >= 50.0:
                result.status = AssessmentStatus.WARNING
            else:
                result.status = AssessmentStatus.CRITICAL

            if score < 50.0:
                result.add_finding(
                    description=f"Poor mobile performance score ({score}/100)",
                    affected_component="PageSpeed / Lighthouse",
                    severity=Severity.HIGH,
                    evidence=f"LCP: {lcp}, TBT: {tbt}, FCP: {fcp}",
                    remediation="Optimize hero images, reduce blocking JavaScript, and leverage browser caching.",
                )
            elif score < 90.0:
                result.add_finding(
                    description=f"Average mobile performance score ({score}/100)",
                    affected_component="PageSpeed / Lighthouse",
                    severity=Severity.LOW,
                    evidence=f"LCP: {lcp}, CLS: {cls_val}",
                    remediation="Review critical rendering path and minify CSS/JS bundles.",
                )

            # High impact audit checks
            for audit_key, comp_name in [
                ("render-blocking-resources", "Render-Blocking Resources"),
                ("unminified-javascript", "JavaScript Optimization"),
                ("unused-css-rules", "CSS Optimization"),
                ("uses-optimized-images", "Image Compression"),
                ("uses-responsive-images", "Responsive Images"),
            ]:
                item = audits.get(audit_key, {})
                if item.get("score") is not None and item.get("score") < 0.8:
                    savings = item.get("displayValue")
                    result.add_finding(
                        description=item.get("title", f"Optimize {comp_name}"),
                        affected_component=f"Performance / {comp_name}",
                        severity=Severity.LOW if item.get("score") > 0.5 else Severity.MEDIUM,
                        evidence=f"Potential savings: {savings}" if savings else None,
                        remediation=item.get("description", "Follow PageSpeed optimization recommendations."),
                    )

        except Exception as exc:
            result.status = AssessmentStatus.FAILED
            result.error_message = f"Google PageSpeed request error: {exc}"

        result.duration_ms = round((time.perf_counter() - start_time) * 1000, 1)
        return result
