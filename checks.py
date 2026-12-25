"""
checks.py
---------
The three checks required by the assignment:

1. check_http   -> is the site up? how fast did it respond?
2. check_ssl    -> when does the SSL certificate expire?
3. check_domain -> when does the domain registration expire? (WHOIS)
"""

import json
import html
import re
import socket
import ssl
import time
import logging
from datetime import datetime, timezone
from urllib.parse import urlparse

import requests
import whois  # pip package: python-whois

import config

logger = logging.getLogger("site_monitor_checks")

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


def _parse_iso_datetime(date_str: str) -> datetime | None:
    if not date_str or not isinstance(date_str, str):
        return None
    try:
        clean = date_str.replace("Z", "+00:00")
        dt = datetime.fromisoformat(clean)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except Exception:
        return None


def _check_domain_rdap(domain: str) -> datetime | None:
    """Query authoritative RDAP endpoints over HTTPS (port 443)."""
    headers = {
        "Accept": "application/rdap+json, application/json",
        "User-Agent": (
            "Mozilla/5.0 (compatible; SiteMonitorBot/2.0; "
            "+https://traceworka.ng/monitor)"
        ),
    }

    # 1. Nigerian domains (.ng, .com.ng, .org.ng, etc.)
    if domain.endswith(".ng"):
        # NiRA authoritative RDAP endpoint
        try:
            resp = requests.get(
                f"https://whois.nic.net.ng/domain/{domain}",
                headers=headers,
                timeout=min(8.0, config.HTTP_TIMEOUT),
            )
            if resp.status_code == 200:
                events = resp.json().get("events", [])
                for ev in events:
                    if ev.get("eventAction") in ("expiration", "registrar expiration"):
                        parsed = _parse_iso_datetime(ev.get("eventDate"))
                        if parsed:
                            return parsed
        except Exception as exc:
            logger.debug("NiRA RDAP request failed for %s: %s", domain, exc)

        # Fallback to NiRA web WHOIS portal
        try:
            resp = requests.get(
                f"https://whois.net.ng/whois?domain={domain}",
                headers=headers,
                timeout=min(8.0, config.HTTP_TIMEOUT),
            )
            pre_matches = re.findall(r"<pre[^>]*>(.*?)</pre>", resp.text, re.DOTALL | re.IGNORECASE)
            if pre_matches:
                data = json.loads(html.unescape(pre_matches[0]))
                events = data.get("events", [])
                for ev in events:
                    if ev.get("eventAction") in ("expiration", "registrar expiration"):
                        parsed = _parse_iso_datetime(ev.get("eventDate"))
                        if parsed:
                            return parsed
        except Exception as exc:
            logger.debug("whois.net.ng fallback failed for %s: %s", domain, exc)

        return None

    # 2. Global domains (.com, .org, .net, .co.uk, etc.) via IANA RDAP bootstrap proxy
    try:
        resp = requests.get(
            f"https://rdap.org/domain/{domain}",
            headers=headers,
            timeout=min(8.0, config.HTTP_TIMEOUT),
            allow_redirects=True,
        )
        if resp.status_code == 200:
            events = resp.json().get("events", [])
            for ev in events:
                if ev.get("eventAction") in ("expiration", "registrar expiration"):
                    parsed = _parse_iso_datetime(ev.get("eventDate"))
                    if parsed:
                        return parsed
    except Exception as exc:
        logger.debug("rdap.org lookup failed for %s: %s", domain, exc)

    return None


def _check_domain_whois(domain: str) -> datetime | None:
    """Fallback query via WHOIS protocol (port 43)."""
    # Specific handling for UK domains (python-whois lacks builtin .uk map)
    if domain.endswith(".uk"):
        try:
            client = whois.NICClient()
            text = client.whois(domain, "whois.nic.uk", 0, timeout=int(config.HTTP_TIMEOUT))
            if text:
                entry = whois.WhoisEntry.load(domain, text)
                expiry = _first(entry.expiration_date)
                if expiry:
                    return expiry
        except Exception as exc:
            logger.debug("whois.nic.uk lookup failed for %s: %s", domain, exc)

    # General python-whois fallback
    try:
        w = whois.whois(domain, timeout=int(config.HTTP_TIMEOUT))
        return _first(w.expiration_date)
    except Exception as exc:
        logger.debug("python-whois lookup failed for %s: %s", domain, exc)
        return None


def check_domain(domain: str) -> dict:
    """Return the domain registration expiry date via resilient RDAP with WHOIS fallback."""
    clean_domain = domain.strip().lower()
    if "://" in clean_domain:
        clean_domain = urlparse(clean_domain).hostname or clean_domain
    clean_domain = clean_domain.split("/")[0].strip()

    try:
        # Tier 1: Authoritative HTTPS RDAP (port 443 - bypasses port 43 firewall / throttling)
        expiry = _check_domain_rdap(clean_domain)

        # Tier 2: WHOIS Fallback (port 43)
        if expiry is None:
            expiry = _check_domain_whois(clean_domain)

        if expiry is None:
            return {"domain_expiry": None, "domain_error": "No expiration date in RDAP or WHOIS response"}

        if expiry.tzinfo is None:
            expiry = expiry.replace(tzinfo=timezone.utc)

        return {"domain_expiry": expiry, "domain_error": None}
    except Exception as exc:
        return {"domain_expiry": None, "domain_error": f"{exc.__class__.__name__}: {exc}"[:200]}




from concurrent.futures import ThreadPoolExecutor, as_completed

from assessments.orchestrator import AssessmentOrchestrator

_orchestrator = AssessmentOrchestrator()


def assess_single_site(site: dict) -> dict:
    """Run comprehensive health, availability, performance, and security assessments."""
    report = _orchestrator.assess_site(site)
    report_dict = report.model_dump()
    if site.get("id") is not None:
        report_dict["site_id"] = site["id"]
    try:
        import db
        db.save_assessment_report(report_dict)
    except Exception as exc:
        logger.error("Failed to persist assessment report for %s: %s", site.get("name"), exc)
    return report_dict


def run_all_assessments(sites: list[dict] | None = None) -> list[dict]:
    """Execute comprehensive assessment across all registered sites concurrently."""
    if sites is None:
        import db
        sites = db.get_all_sites()
    if not sites:
        return []

    reports = []
    with ThreadPoolExecutor(max_workers=min(5, len(sites))) as executor:
        futures = {executor.submit(assess_single_site, site): site for site in sites}
        for future in as_completed(futures):
            site = futures[future]
            try:
                reports.append(future.result())
            except Exception as exc:
                logger.error("Assessment failed for %s: %s", site.get("name"), exc)
    return reports


def _check_single_site(site: dict) -> dict:
    result = {"site_id": site.get("id"), "site_name": site["name"], "url": site["url"]}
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


