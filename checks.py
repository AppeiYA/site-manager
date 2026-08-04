"""
checks.py
---------
The three checks required by the assignment:

1. check_http   -> is the site up? how fast did it respond?
2. check_ssl    -> when does the SSL certificate expire?
3. check_domain -> when does the domain registration expire? (WHOIS)
"""

import socket
import ssl
import time
import logging
from datetime import datetime, timezone
from urllib.parse import urlparse

import requests
import whois  # pip package: python-whois

import config

# Silence noisy socket error logging from python-whois library
logging.getLogger("whois").setLevel(logging.CRITICAL)
logging.getLogger("whois.whois").setLevel(logging.CRITICAL)



def _hostname_from_url(url: str) -> str:
    return urlparse(url).hostname


def check_http(url: str) -> dict:
    """Check whether a site responds, its status code, and response time."""
    start = time.perf_counter()
    try:
        resp = requests.get(
            url,
            timeout=config.HTTP_TIMEOUT,
            headers={
                "User-Agent": (
                    "Mozilla/5.0 (compatible; SiteMonitorBot/1.0; "
                    "+https://traceworka.ng/monitor)"
                )
            },
            allow_redirects=True,
        )
        elapsed_ms = (time.perf_counter() - start) * 1000
        is_up = resp.status_code < 400
        return {
            "is_up": is_up,
            "http_status": resp.status_code,
            "response_time_ms": round(elapsed_ms, 1),
            "is_slow": elapsed_ms / 1000 > config.SLOW_RESPONSE_THRESHOLD,
            "error_message": None if is_up else f"HTTP {resp.status_code}",
        }
    except requests.exceptions.RequestException as exc:
        elapsed_ms = (time.perf_counter() - start) * 1000
        return {
            "is_up": False,
            "http_status": None,
            "response_time_ms": round(elapsed_ms, 1),
            "is_slow": False,
            "error_message": str(exc.__class__.__name__) + ": " + str(exc)[:200],
        }


def check_ssl(url: str) -> dict:
    """Return the SSL certificate expiry date for a URL's host."""
    hostname = _hostname_from_url(url)
    port = 443
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=config.HTTP_TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
        expiry_str = cert["notAfter"]  # e.g. 'Sep  3 12:00:00 2026 GMT'
        expiry = datetime.strptime(expiry_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        return {"ssl_expiry": expiry, "ssl_error": None}
    except Exception as exc:
        return {"ssl_expiry": None, "ssl_error": f"{exc.__class__.__name__}: {exc}"[:200]}


def _first(value):
    """WHOIS libraries sometimes return a list of dates instead of one."""
    if isinstance(value, list):
        return value[0] if value else None
    return value


def check_domain(domain: str) -> dict:
    """Return the domain registration expiry date via WHOIS."""
    old_timeout = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(config.HTTP_TIMEOUT)
        w = whois.whois(domain)
        expiry = _first(w.expiration_date)
        if expiry is None:
            return {"domain_expiry": None, "domain_error": "No expiration_date in WHOIS response"}
        if expiry.tzinfo is None:
            expiry = expiry.replace(tzinfo=timezone.utc)
        return {"domain_expiry": expiry, "domain_error": None}
    except Exception as exc:
        return {"domain_expiry": None, "domain_error": f"{exc.__class__.__name__}: {exc}"[:200]}
    finally:
        socket.setdefaulttimeout(old_timeout)



from concurrent.futures import ThreadPoolExecutor


def _check_single_site(site: dict) -> dict:
    result = {"site_name": site["name"], "url": site["url"]}
    result.update(check_http(site["url"]))
    result.update(check_ssl(site["url"]))
    result.update(check_domain(site["domain"]))
    return result


def run_all_checks(sites: list[dict] | None = None) -> list[dict]:
    """Run HTTP + SSL + domain checks for every configured site concurrently."""
    if sites is None:
        import db
        sites = db.get_all_sites()
    with ThreadPoolExecutor(max_workers=min(10, len(sites))) as executor:
        results = list(executor.map(_check_single_site, sites))
    return results


