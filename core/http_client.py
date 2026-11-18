"""
core/http_client.py
-------------------
Resilient HTTP client helper for external API providers:
- Exponential backoff retry policy for transient errors (429, 500, 502, 503, 504)
- Immediate abort for permanent errors (401, 403, 400)
- Provider-specific rate limiting and concurrency throttling
- Context-aware timeout and structured logging
"""

import time
import logging
import threading
from typing import Optional, Dict, Any, Callable
import requests

logger = logging.getLogger("site_monitor_http_client")


class RateLimiter:
    """Thread-safe rate limiter enforcing a minimum interval between requests."""
    def __init__(self, min_interval_seconds: float = 0.25):
        self.min_interval = min_interval_seconds
        self.last_call = 0.0
        self.lock = threading.Lock()

    def wait(self):
        with self.lock:
            now = time.time()
            elapsed = now - self.last_call
            if elapsed < self.min_interval:
                time.sleep(self.min_interval - elapsed)
            self.last_call = time.time()


# Global rate limiters by provider name
PROVIDER_RATE_LIMITERS = {
    "virustotal": RateLimiter(min_interval_seconds=0.5),  # Respect API quotas
    "pagespeed": RateLimiter(min_interval_seconds=0.2),
    "uptimerobot": RateLimiter(min_interval_seconds=0.2),
    "ssllabs": RateLimiter(min_interval_seconds=1.0),     # SSL Labs requires polite rate
    "urlscan": RateLimiter(min_interval_seconds=0.5),
    "sucuri": RateLimiter(min_interval_seconds=0.5),
}


def resilient_request(
    method: str,
    url: str,
    provider: Optional[str] = None,
    max_retries: int = 2,
    backoff_factor: float = 1.0,
    timeout: float = 10.0,
    **kwargs
) -> requests.Response:
    """
    Execute an HTTP request with provider rate-limiting and transient retry handling.
    Permanent failures (401, 403, 400, 404) are NOT retried.
    Transient failures (429, 500, 502, 503, 504, network timeouts) are retried with exponential backoff.
    """
    if provider and provider in PROVIDER_RATE_LIMITERS:
        PROVIDER_RATE_LIMITERS[provider].wait()

    attempt = 0
    while True:
        try:
            resp = requests.request(method, url, timeout=timeout, **kwargs)

            # Permanent failure: do not retry
            if resp.status_code in (400, 401, 403, 404):
                return resp

            # Transient failure: retry if attempts remain
            if resp.status_code in (429, 500, 502, 503, 504):
                attempt += 1
                if attempt > max_retries:
                    return resp
                sleep_sec = backoff_factor * (2 ** (attempt - 1))
                # Check for Retry-After header
                retry_after = resp.headers.get("Retry-After")
                if retry_after:
                    try:
                        sleep_sec = max(sleep_sec, float(retry_after))
                    except ValueError:
                        pass
                logger.warning(
                    "[%s] Transient HTTP %d for %s; retrying in %.1fs (attempt %d/%d)",
                    provider or "http", resp.status_code, url, sleep_sec, attempt, max_retries
                )
                time.sleep(sleep_sec)
                continue

            return resp

        except (requests.exceptions.Timeout, requests.exceptions.ConnectionError) as exc:
            attempt += 1
            if attempt > max_retries:
                logger.error("[%s] Request failed after %d retries: %s", provider or "http", max_retries, exc)
                raise
            sleep_sec = backoff_factor * (2 ** (attempt - 1))
            logger.warning(
                "[%s] Network error %s for %s; retrying in %.1fs (attempt %d/%d)",
                provider or "http", exc.__class__.__name__, url, sleep_sec, attempt, max_retries
            )
            time.sleep(sleep_sec)
