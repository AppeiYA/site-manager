"""
tests/test_security.py
----------------------
Unit tests for SSRF protection, host validation, and safe request helper.
"""

import pytest
import ipaddress
from core.security import (
    validate_target_url,
    validate_hostname,
    is_ip_blocked,
    SecurityValidationError,
)


def test_is_ip_blocked():
    # Loopback
    assert is_ip_blocked(ipaddress.ip_address("127.0.0.1"))
    assert is_ip_blocked(ipaddress.ip_address("::1"))

    # Private RFC 1918
    assert is_ip_blocked(ipaddress.ip_address("10.0.0.1"))
    assert is_ip_blocked(ipaddress.ip_address("172.16.0.5"))
    assert is_ip_blocked(ipaddress.ip_address("192.168.1.1"))

    # Cloud metadata
    assert is_ip_blocked(ipaddress.ip_address("169.254.169.254"))

    # Public IP
    assert not is_ip_blocked(ipaddress.ip_address("8.8.8.8"))
    assert not is_ip_blocked(ipaddress.ip_address("1.1.1.1"))


def test_validate_target_url_rejects_private_ips():
    with pytest.raises(SecurityValidationError, match="restricted"):
        validate_target_url("http://127.0.0.1/admin")

    with pytest.raises(SecurityValidationError, match="restricted"):
        validate_target_url("http://169.254.169.254/latest/meta-data/")

    with pytest.raises(SecurityValidationError, match="restricted"):
        validate_target_url("http://192.168.1.100")


def test_validate_target_url_scheme_restriction():
    with pytest.raises(SecurityValidationError, match="Scheme 'ftp' not allowed"):
        validate_target_url("ftp://example.com/file.txt")

    with pytest.raises(SecurityValidationError, match="Scheme 'file' not allowed"):
        validate_target_url("file:///etc/passwd")


def test_validate_target_url_accepts_clean_public_url():
    from unittest.mock import patch
    with patch("core.security.socket.getaddrinfo") as mock_dns:
        mock_dns.return_value = [(2, 1, 6, '', ('93.184.216.34', 0))]
        url = validate_target_url("example.com")
        assert url == "https://example.com"
