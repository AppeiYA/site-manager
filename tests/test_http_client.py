"""
tests/test_http_client.py
-------------------------
Unit tests for resilient HTTP client, backoff retry policy, and rate limiter.
"""

from unittest.mock import patch, MagicMock
import requests
from core.http_client import resilient_request, RateLimiter


def test_rate_limiter():
    limiter = RateLimiter(min_interval_seconds=0.01)
    limiter.wait()
    limiter.wait()
    assert limiter.last_call > 0


def test_resilient_request_permanent_error_no_retry():
    mock_resp = MagicMock()
    mock_resp.status_code = 401  # Unauthorized

    with patch("requests.request", return_value=mock_resp) as mock_req:
        resp = resilient_request("GET", "https://api.example.com", max_retries=3)
        assert resp.status_code == 401
        assert mock_req.call_count == 1  # Exactly 1 call, no retries on 401


def test_resilient_request_transient_error_retry():
    mock_500 = MagicMock()
    mock_500.status_code = 500
    mock_500.headers = {}

    mock_200 = MagicMock()
    mock_200.status_code = 200

    # Return 500 first, then 200 on retry
    with patch("requests.request", side_effect=[mock_500, mock_200]) as mock_req:
        resp = resilient_request("GET", "https://api.example.com", max_retries=2, backoff_factor=0.01)
        assert resp.status_code == 200
        assert mock_req.call_count == 2
