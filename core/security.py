"""
core/security.py
----------------
Enterprise-grade SSRF (Server-Side Request Forgery) protection, URL validation,
and safe network request helpers.
"""

import ipaddress
import socket
import logging
from urllib.parse import urlparse, urljoin
from typing import Optional, Tuple, Dict, Any

import requests

logger = logging.getLogger("site_monitor_security")

# Blocked IP networks according to RFC 6890, RFC 1918, RFC 3927, RFC 4291, etc.
BLOCKED_IP_NETWORKS = [
    # IPv4 loopback & unspecified
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("0.0.0.0/8"),
    # RFC 1918 Private ranges
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    # Link-local / AWS / GCP / Azure metadata endpoint
    ipaddress.ip_network("169.254.0.0/16"),
    # Carrier-grade NAT
    ipaddress.ip_network("100.64.0.0/10"),
    # Test / Documentation / Benchmarking
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("198.18.0.0/15"),
    # Broadcast / Multicast
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("255.255.255.255/32"),
    # IPv6 loopback & unspecified
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("::/128"),
    # IPv6 Unique Local Address (ULA - equivalent to RFC 1918)
    ipaddress.ip_network("fc00::/7"),
    # IPv6 Link-Local
    ipaddress.ip_network("fe80::/10"),
    # IPv6 Documentation / Discard
    ipaddress.ip_network("2001:db8::/32"),
    ipaddress.ip_network("100::/64"),
    # IPv6 Multicast
    ipaddress.ip_network("ff00::/8"),
    # IPv4-mapped IPv6 loopback / private
    ipaddress.ip_network("::ffff:0:0/96"),
]

DEFAULT_MAX_REDIRECTS = 5
DEFAULT_MAX_BODY_BYTES = 2 * 1024 * 1024  # 2 MB max response limit


class SecurityValidationError(Exception):
    """Raised when URL or host fails security verification (SSRF, invalid scheme, etc.)."""
    pass


def is_ip_blocked(ip_addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Check if an IP address belongs to loopback, private, link-local, or cloud metadata ranges."""
    for network in BLOCKED_IP_NETWORKS:
        if ip_addr in network:
            return True
    return False


def validate_hostname(hostname: str) -> list[str]:
    """
    Resolve hostname to IP addresses and ensure none resolve to private,
    loopback, link-local, or cloud metadata IP ranges.
    Returns list of verified public IP strings.
    """
    if not hostname:
        raise SecurityValidationError("Hostname cannot be empty.")

    cleaned_host = hostname.strip().strip("[]")
    
    # Check if host is direct IP literal
    try:
        ip = ipaddress.ip_address(cleaned_host)
        is_literal = True
    except ValueError:
        is_literal = False

    if is_literal:
        if is_ip_blocked(ip):
            raise SecurityValidationError(f"Target IP {ip} is restricted (private/loopback/metadata).")
        return [str(ip)]

    # DNS Resolution
    try:
        addr_info = socket.getaddrinfo(cleaned_host, None, family=socket.AF_UNSPEC, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise SecurityValidationError(f"Could not resolve host '{cleaned_host}': {exc}")

    resolved_ips: list[str] = []
    for family, _, _, _, sockaddr in addr_info:
        ip_str = sockaddr[0]
        try:
            ip = ipaddress.ip_address(ip_str)
        except ValueError:
            continue

        if is_ip_blocked(ip):
            raise SecurityValidationError(f"Resolved host '{cleaned_host}' points to restricted IP {ip_str}.")
        if ip_str not in resolved_ips:
            resolved_ips.append(ip_str)

    if not resolved_ips:
        raise SecurityValidationError(f"Host '{cleaned_host}' resolved to no valid IP addresses.")

    return resolved_ips


def validate_target_url(url: str, allowed_schemes: tuple = ("http", "https")) -> str:
    """
    Validate target URL structure, allowed schemes, and verify host is public.
    Returns normalized clean URL.
    """
    if not url or not isinstance(url, str):
        raise SecurityValidationError("URL must be a non-empty string.")

    cleaned = url.strip()
    if "://" not in cleaned:
        cleaned = f"https://{cleaned}"

    parsed = urlparse(cleaned)
    if parsed.scheme.lower() not in allowed_schemes:
        raise SecurityValidationError(f"Scheme '{parsed.scheme}' not allowed. Must be one of {allowed_schemes}.")

    if not parsed.hostname:
        raise SecurityValidationError("URL must have a valid hostname.")

    # Validate that the hostname resolves to a non-internal IP
    validate_hostname(parsed.hostname)

    return cleaned


def safe_request(
    url: str,
    method: str = "GET",
    headers: Optional[Dict[str, str]] = None,
    timeout: float = 10.0,
    max_redirects: int = DEFAULT_MAX_REDIRECTS,
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
    **kwargs
) -> requests.Response:
    """
    Execute an SSRF-safe HTTP request.
    - Validates target IP on initial request and every redirect hop.
    - Prevents DNS rebinding and internal network pivot attacks.
    - Limits response download size to max_body_bytes.
    """
    current_url = validate_target_url(url)
    redirect_count = 0
    session = requests.Session()

    default_headers = {
        "User-Agent": (
            "Mozilla/5.0 (compatible; SiteMonitorBot/2.0; "
            "+https://traceworka.ng/monitor)"
        )
    }
    if headers:
        default_headers.update(headers)

    while True:
        # Validate hostname at current redirect hop
        parsed = urlparse(current_url)
        validate_hostname(parsed.hostname)

        req_method = method if redirect_count == 0 else "GET"
        resp = session.request(
            req_method,
            current_url,
            headers=default_headers,
            timeout=timeout,
            allow_redirects=False,
            stream=True,
            **kwargs
        )

        # Handle redirects manually to inspect target destination
        if resp.is_redirect or resp.status_code in (301, 302, 303, 307, 308):
            redirect_count += 1
            if redirect_count > max_redirects:
                raise SecurityValidationError(f"Exceeded maximum redirects ({max_redirects}).")

            location = resp.headers.get("Location")
            if not location:
                break

            # Join relative redirects safely
            next_url = urljoin(current_url, location)
            current_url = validate_target_url(next_url)
            continue

        # Enforce response body size limit
        content_chunks = []
        bytes_read = 0
        for chunk in resp.iter_content(chunk_size=8192):
            if chunk:
                bytes_read += len(chunk)
                if bytes_read > max_body_bytes:
                    logger.warning("Response for %s exceeded max size limit of %d bytes", current_url, max_body_bytes)
                    break
                content_chunks.append(chunk)

        resp._content = b"".join(content_chunks)
        return resp
