"""
assessments/ssl_tls/native_ssl.py
---------------------------------
Comprehensive native SSL/TLS assessment:
- Certificate expiration and validity window
- Issuer, Subject, SANs (Subject Alternative Names)
- Certificate chain validation
- Protocol version negotiation (TLS 1.0, 1.1, 1.2, 1.3)
- Weak protocol & cipher suite detection
"""

import time
import socket
import ssl
import logging
from datetime import datetime, timezone
from urllib.parse import urlparse
from typing import Optional, List, Dict, Any

from assessments.base import (
    BaseAssessmentAdapter,
    CategoryResult,
    AssessmentStatus,
    Severity,
)

logger = logging.getLogger("site_monitor_ssl")


class NativeSSLAdapter(BaseAssessmentAdapter):
    category = "ssl_tls"
    provider_name = "native_ssl"

    def __init__(self, timeout: float = 8.0):
        super().__init__(is_enabled=True, timeout=timeout)

    def _test_tls_version(self, hostname: str, port: int, version: ssl.TLSVersion) -> bool:
        """Test if the server negotiates a handshake with a specific TLS version."""
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.minimum_version = version
            ctx.maximum_version = version
            with socket.create_connection((hostname, port), timeout=min(3.0, self.timeout)) as sock:
                with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                    return True
        except Exception:
            return False

    def assess(self, url: str, domain: str) -> CategoryResult:
        start_time = time.perf_counter()
        clean_domain = domain.strip().lower()
        if "://" in clean_domain:
            clean_domain = urlparse(clean_domain).hostname or clean_domain
        clean_domain = clean_domain.split("/")[0].strip()

        result = CategoryResult(
            category=self.category,
            provider=self.provider_name,
            status=AssessmentStatus.HEALTHY,
            score=100.0,
            raw_metadata={},
        )

        port = 443
        # 1. Main Certificate Check (Chain & Expiry)
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((clean_domain, port), timeout=self.timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=clean_domain) as ssock:
                    cert = ssock.getpeercert()
                    cipher = ssock.cipher()
                    negotiated_version = ssock.version()
        except ssl.SSLCertVerificationError as exc:
            result.status = AssessmentStatus.CRITICAL
            result.score = 10.0
            result.error_message = f"SSL Certificate Verification Failed: {exc}"
            result.add_finding(
                description=f"Invalid or Untrusted SSL Certificate: {exc}",
                affected_component="TLS Certificate",
                severity=Severity.CRITICAL,
                remediation="Renew or replace the SSL certificate with one signed by a trusted Certificate Authority.",
            )
            result.duration_ms = (time.perf_counter() - start_time) * 1000
            return result
        except Exception as exc:
            result.status = AssessmentStatus.FAILED
            result.score = 0.0
            result.error_message = f"Failed to establish TLS connection: {exc}"
            result.duration_ms = (time.perf_counter() - start_time) * 1000
            return result

        # Parse Expiry & Issuer
        not_after_str = cert.get("notAfter")
        not_before_str = cert.get("notBefore")
        expiry_dt = None
        if not_after_str:
            try:
                expiry_dt = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            except Exception:
                pass

        issuer_dict = dict(x[0] for x in cert.get("issuer", []))
        subject_dict = dict(x[0] for x in cert.get("subject", []))
        sans = [entry[1] for entry in cert.get("subjectAltName", []) if entry[0] == "DNS"]

        result.raw_metadata = {
            "issuer": issuer_dict.get("organizationName") or issuer_dict.get("commonName"),
            "subject": subject_dict.get("commonName"),
            "sans": sans,
            "expiry": expiry_dt.isoformat() if expiry_dt else None,
            "negotiated_version": negotiated_version,
            "cipher": cipher,
        }

        # Expiry evaluation
        score_deductions = 0.0
        if expiry_dt:
            days_left = (expiry_dt - datetime.now(timezone.utc)).days
            result.raw_metadata["days_until_expiry"] = days_left
            if days_left < 0:
                result.add_finding(
                    description=f"SSL certificate expired on {expiry_dt.strftime('%Y-%m-%d')}",
                    affected_component="TLS Certificate Expiration",
                    severity=Severity.CRITICAL,
                    remediation="Renew your SSL certificate immediately.",
                )
                score_deductions += 50.0
            elif days_left < 7:
                result.add_finding(
                    description=f"SSL certificate expires in {days_left} days",
                    affected_component="TLS Certificate Expiration",
                    severity=Severity.HIGH,
                    evidence=f"Expires {expiry_dt.strftime('%Y-%m-%d')}",
                    remediation="Renew certificate to prevent immediate service disruption.",
                )
                score_deductions += 25.0
            elif days_left < 30:
                result.add_finding(
                    description=f"SSL certificate expires soon ({days_left} days remaining)",
                    affected_component="TLS Certificate Expiration",
                    severity=Severity.LOW,
                    evidence=f"Expires {expiry_dt.strftime('%Y-%m-%d')}",
                    remediation="Schedule certificate renewal before expiration.",
                )
                score_deductions += 5.0

        # Protocol support checks (TLS 1.0, 1.1, 1.2, 1.3)
        protocol_support = {}
        if hasattr(ssl, "TLSVersion"):
            protocol_support["TLSv1.3"] = self._test_tls_version(clean_domain, port, ssl.TLSVersion.TLSv1_3)
            protocol_support["TLSv1.2"] = self._test_tls_version(clean_domain, port, ssl.TLSVersion.TLSv1_2)

            has_tls11 = self._test_tls_version(clean_domain, port, ssl.TLSVersion.TLSv1_1)
            protocol_support["TLSv1.1"] = has_tls11
            if has_tls11:
                result.add_finding(
                    description="Server supports deprecated TLS 1.1 protocol",
                    affected_component="TLS Protocol Configuration",
                    severity=Severity.MEDIUM,
                    remediation="Disable TLS 1.1 in your web server configuration.",
                )
                score_deductions += 15.0

            has_tls10 = self._test_tls_version(clean_domain, port, ssl.TLSVersion.TLSv1)
            protocol_support["TLSv1.0"] = has_tls10
            if has_tls10:
                result.add_finding(
                    description="Server supports deprecated TLS 1.0 protocol",
                    affected_component="TLS Protocol Configuration",
                    severity=Severity.HIGH,
                    remediation="Disable TLS 1.0 in your web server configuration (PCI-DSS non-compliant).",
                )
                score_deductions += 20.0

            if not protocol_support.get("TLSv1.3"):
                result.add_finding(
                    description="TLS 1.3 is not supported by the server",
                    affected_component="TLS Protocol Configuration",
                    severity=Severity.INFO,
                    remediation="Enable TLS 1.3 for enhanced security and faster connection handshakes.",
                )

        result.raw_metadata["protocol_support"] = protocol_support

        # Cipher inspection
        if cipher:
            cipher_name, proto, bits = cipher
            if bits and bits < 128:
                result.add_finding(
                    description=f"Weak cipher suite negotiated ({cipher_name}, {bits} bits)",
                    affected_component="TLS Cipher Suite",
                    severity=Severity.HIGH,
                    remediation="Reconfigure cipher suites to prefer AES-GCM or CHACHA20 with at least 128-bit key length.",
                )
                score_deductions += 25.0

        final_score = max(0.0, 100.0 - score_deductions)
        result.score = round(final_score, 1)
        if result.score >= 80.0:
            result.status = AssessmentStatus.HEALTHY
        elif result.score >= 50.0:
            result.status = AssessmentStatus.WARNING
        else:
            result.status = AssessmentStatus.CRITICAL

        result.duration_ms = round((time.perf_counter() - start_time) * 1000, 1)
        return result
