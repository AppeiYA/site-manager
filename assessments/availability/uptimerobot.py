"""
assessments/availability/uptimerobot.py
---------------------------------------
UptimeRobot API v2 provider adapter:
- Monitor status & availability
- Uptime ratios (24h, 7d, 30d)
- Response time tracking
- Log history and downtime events
- Integrated with resilient HTTP client (rate limits & retries)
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

logger = logging.getLogger("site_monitor_uptimerobot")


class UptimeRobotAdapter(BaseAssessmentAdapter):
    category = "availability"
    provider_name = "uptimerobot"
    API_URL = "https://api.uptimerobot.com/v2/getMonitors"

    def __init__(self, api_key: Optional[str] = None, timeout: float = 8.0):
        self.api_key = api_key if api_key is not None else config.UPTIMEROBOT_API_KEY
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
            result.error_message = "UptimeRobot API key not configured."
            result.duration_ms = (time.perf_counter() - start_time) * 1000
            return result

        payload = {
            "api_key": self.api_key,
            "format": "json",
            "search": domain,
            "custom_uptime_ratios": "1-7-30",
            "response_times": "1",
            "response_times_limit": "5",
            "logs": "1",
            "logs_limit": "5",
        }

        try:
            resp = resilient_request(
                "POST",
                self.API_URL,
                provider="uptimerobot",
                data=payload,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                timeout=self.timeout,
            )

            if resp.status_code == 401 or resp.status_code == 403:
                result.status = AssessmentStatus.FAILED
                result.error_message = "UptimeRobot authentication failed: invalid API key."
                result.duration_ms = (time.perf_counter() - start_time) * 1000
                return result

            data = resp.json()

            if data.get("stat") != "ok":
                err = data.get("error", {})
                result.status = AssessmentStatus.FAILED
                result.error_message = f"UptimeRobot error: {err.get('message', 'Unknown error')}"
                result.duration_ms = (time.perf_counter() - start_time) * 1000
                return result

            monitors = data.get("monitors", [])
            if not monitors:
                result.status = AssessmentStatus.NOT_ASSESSED
                result.error_message = f"No active UptimeRobot monitor found matching '{domain}'."
                result.duration_ms = (time.perf_counter() - start_time) * 1000
                return result

            normalized_domain = domain.lower().strip().rstrip(".")
            normalized_url = url.lower().rstrip("/")
            matching_monitors = [
                monitor for monitor in monitors
                if normalized_domain in str(monitor.get("url", "")).lower()
                or normalized_domain in str(monitor.get("friendly_name", "")).lower()
                or normalized_url == str(monitor.get("url", "")).lower().rstrip("/")
            ]
            if not matching_monitors and len(monitors) == 1:
                matching_monitors = monitors
            if not matching_monitors:
                result.status = AssessmentStatus.NOT_ASSESSED
                result.error_message = (
                    f"UptimeRobot returned {len(monitors)} monitor(s), but none matched "
                    f"the target domain '{domain}'."
                )
                result.raw_metadata = {
                    "returned_monitors": [
                        {
                            "id": monitor.get("id"),
                            "friendly_name": monitor.get("friendly_name"),
                            "url": monitor.get("url"),
                        }
                        for monitor in monitors
                    ]
                }
                result.duration_ms = (time.perf_counter() - start_time) * 1000
                return result

            mon = matching_monitors[0]
            raw_status_code = mon.get("status")  # 0: paused, 1: not checked, 2: up, 8: seems down, 9: down
            try:
                status_code = int(raw_status_code)
            except (TypeError, ValueError):
                status_code = None
            uptime_ratios = mon.get("custom_uptime_ratio", "").split("-")
            ratio_24h = float(uptime_ratios[0]) if len(uptime_ratios) >= 1 and uptime_ratios[0] else None
            ratio_7d = float(uptime_ratios[1]) if len(uptime_ratios) >= 2 and uptime_ratios[1] else None
            ratio_30d = float(uptime_ratios[2]) if len(uptime_ratios) >= 3 and uptime_ratios[2] else 100.0

            result.raw_metadata = {
                "id": mon.get("id"),
                "friendly_name": mon.get("friendly_name"),
                "status_code": status_code,
                "uptime_24h": ratio_24h,
                "uptime_7d": ratio_7d,
                "uptime_30d": ratio_30d,
                "average_response_time": mon.get("average_response_time"),
                "recent_logs": mon.get("logs", []),
            }

            result.score = ratio_30d
            if status_code == 2:
                result.status = AssessmentStatus.HEALTHY
            elif status_code in (8, 9):
                result.status = AssessmentStatus.CRITICAL
                result.add_finding(
                    description=f"Website is currently DOWN according to UptimeRobot (Status {status_code})",
                    affected_component="Availability / Monitor",
                    severity=Severity.CRITICAL,
                    remediation="Check server status, reverse proxy, and network connectivity.",
                )
            else:
                result.status = AssessmentStatus.WARNING

            if ratio_30d < 99.0:
                result.add_finding(
                    description=f"30-day uptime ratio is degraded ({ratio_30d}%)",
                    affected_component="Uptime SLA",
                    severity=Severity.MEDIUM if ratio_30d > 95.0 else Severity.HIGH,
                    evidence=f"Uptime ratios: {mon.get('custom_uptime_ratio')}",
                    remediation="Investigate root cause of historical outages in server logs.",
                )

        except Exception as exc:
            result.status = AssessmentStatus.FAILED
            result.error_message = f"UptimeRobot request failed: {exc}"

        result.duration_ms = round((time.perf_counter() - start_time) * 1000, 1)
        return result
