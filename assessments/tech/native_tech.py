"""
assessments/tech/native_tech.py
-------------------------------
Internal, zero-external-dependency technology fingerprinting engine:
- Server signatures (Server, X-Powered-By, via headers)
- Meta generator tags (<meta name="generator" content="...">)
- Common web application & CMS fingerprints (WordPress, Shopify, Drupal, Joomla,
  Laravel, Next.js, Nuxt, React, Vue, Angular, Bootstrap, Tailwind, etc.)
- Script and stylesheet patterns
- Advisory only: websites can obfuscate or strip headers.
"""

import re
import time
import logging
from typing import Dict, List, Any
from urllib.parse import urlparse

from core.security import safe_request
from assessments.base import (
    BaseAssessmentAdapter,
    CategoryResult,
    AssessmentStatus,
    Severity,
)

logger = logging.getLogger("site_monitor_native_tech")

# Signature patterns for internal detection
CMS_PATTERNS = {
    "WordPress": [
        r"/wp-content/",
        r"/wp-includes/",
        r"<meta name=[\"']generator[\"'] content=[\"']WordPress",
        r"wp-block-",
    ],
    "Shopify": [
        r"cdn\.shopify\.com",
        r"Shopify\.shop",
        r"Shopify\.theme",
    ],
    "Drupal": [
        r"Drupal\.settings",
        r"<meta name=[\"']generator[\"'] content=[\"']Drupal",
        r"/sites/default/files/",
    ],
    "Joomla": [
        r"<meta name=[\"']generator[\"'] content=[\"']Joomla",
        r"/media/system/js/",
    ],
    "Ghost": [
        r"<meta name=[\"']generator[\"'] content=[\"']Ghost",
        r"ghost-portal",
    ],
    "Wix": [
        r"wix\.com",
        r"X-Wix-Renderer-Server",
        r"_wixData",
    ],
    "Squarespace": [
        r"squarespace\.com",
        r"static1\.squarespace\.com",
    ],
}

FRONTEND_PATTERNS = {
    "React": [r"react\.production\.min\.js", r"_reactListening", r"data-reactroot"],
    "Next.js": [r"/_next/static/", r"__NEXT_DATA__"],
    "Vue.js": [r"vue\.runtime\.min\.js", r"v-bind", r"v-cloak", r"data-v-"],
    "Nuxt.js": [r"/_nuxt/", r"__NUXT__"],
    "Angular": [r"ng-version", r"angular\.min\.js", r"ng-app"],
    "Bootstrap": [r"bootstrap(?:\.bundle)?(?:\.min)?\.(?:js|css)"],
    "Tailwind CSS": [r"tailwind", r"tw-"],
    "jQuery": [r"jquery(?:\.min)?\.js", r"jQuery\s*v[0-9]"],
}

ANALYTICS_PATTERNS = {
    "Google Analytics / GTM": [r"googletagmanager\.com", r"google-analytics\.com", r"gtag\("],
    "Meta Pixel": [r"connect\.facebook\.net", r"fbevents\.js"],
    "Hotjar": [r"static\.hotjar\.com", r"_hjSettings"],
}


class NativeTechnologyAdapter(BaseAssessmentAdapter):
    category = "technology"
    provider_name = "native_tech_detector"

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

        detected_categories: Dict[str, List[str]] = {
            "cms": [],
            "web_servers": [],
            "programming_languages": [],
            "frontend_frameworks": [],
            "analytics": [],
            "cdn": [],
            "all": [],
        }

        try:
            resp = safe_request(url, method="GET", timeout=self.timeout, max_body_bytes=512 * 1024)
            headers = {k.lower(): v for k, v in resp.headers.items()}
            html = resp.text

            # 1. Server & Backend signatures from HTTP headers
            server_hdr = headers.get("server")
            if server_hdr:
                detected_categories["web_servers"].append(server_hdr)
                detected_categories["all"].append(f"Server: {server_hdr}")
                if "cloudflare" in server_hdr.lower():
                    detected_categories["cdn"].append("Cloudflare")

            powered_by = headers.get("x-powered-by")
            if powered_by:
                detected_categories["programming_languages"].append(powered_by)
                detected_categories["all"].append(f"Powered-By: {powered_by}")

            cf_ray = headers.get("cf-ray")
            if cf_ray and "Cloudflare" not in detected_categories["cdn"]:
                detected_categories["cdn"].append("Cloudflare")
                detected_categories["all"].append("CDN: Cloudflare")

            # 2. CMS Fingerprints
            is_wordpress = False
            for cms_name, patterns in CMS_PATTERNS.items():
                if any(re.search(pat, html, re.IGNORECASE) for pat in patterns):
                    detected_categories["cms"].append(cms_name)
                    detected_categories["all"].append(f"CMS: {cms_name}")
                    if cms_name == "WordPress":
                        is_wordpress = True

            # 3. Frontend Frameworks
            for fe_name, patterns in FRONTEND_PATTERNS.items():
                if any(re.search(pat, html, re.IGNORECASE) for pat in patterns):
                    detected_categories["frontend_frameworks"].append(fe_name)
                    detected_categories["all"].append(f"Frontend: {fe_name}")

            # 4. Analytics
            for an_name, patterns in ANALYTICS_PATTERNS.items():
                if any(re.search(pat, html, re.IGNORECASE) for pat in patterns):
                    detected_categories["analytics"].append(an_name)
                    detected_categories["all"].append(f"Analytics: {an_name}")

            result.raw_metadata = {
                "detected": detected_categories,
                "is_wordpress": is_wordpress,
                "total_technologies": len(detected_categories["all"]),
            }

            if is_wordpress:
                result.add_finding(
                    description="WordPress CMS identified via internal signature detection",
                    affected_component="CMS Ecosystem",
                    severity=Severity.INFO,
                    evidence="Detected WordPress theme/script asset markers",
                    remediation="Maintain core, theme, and plugin updates to prevent known security vulnerabilities.",
                )

            result.evidence = (
                f"Identified {len(detected_categories['all'])} technology component(s) internally. "
                "Notice: Signatures are non-definitive heuristics."
            )

        except Exception as exc:
            result.status = AssessmentStatus.FAILED
            result.error_message = f"Native technology detection failed: {exc}"

        result.duration_ms = round((time.perf_counter() - start_time) * 1000, 1)
        return result
