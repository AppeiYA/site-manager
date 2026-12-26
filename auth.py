"""
auth.py
-------
Google OAuth 2.0 login helpers.

Flow
----
1.  /auth/google        — build the Google authorisation URL with state + PKCE,
                          store both in a short-lived signed cookie.
2.  /oauth2callback     — verify state, exchange code (with code_verifier),
                          verify ID token server-side, look up or create the
                          user record, store encrypted refresh token, issue
                          session cookie.

Token encryption
----------------
Refresh tokens are encrypted with Fernet (AES-128-CBC + HMAC-SHA256) using the
TOKEN_ENCRYPTION_KEY env var before they are written to the database.
"""

import base64
import hashlib
import hmac
import json
import logging
import os
import secrets
import time
import urllib.parse
from datetime import datetime, timedelta, timezone
from typing import Optional

import requests
from cryptography.fernet import Fernet, InvalidToken
from google.auth.transport import requests as google_requests
from google.oauth2 import id_token as google_id_token

import config

logger = logging.getLogger("site_monitor_auth")

# ---------------------------------------------------------------------------
# Fernet token encryption
# ---------------------------------------------------------------------------

def _fernet() -> Fernet:
    """Return a Fernet instance built from TOKEN_ENCRYPTION_KEY."""
    key = config.TOKEN_ENCRYPTION_KEY
    if not key:
        raise RuntimeError("TOKEN_ENCRYPTION_KEY is not set.")
    # Accept either a raw 32+-char secret or an already-base64url-encoded Fernet key.
    try:
        return Fernet(key.encode())
    except Exception:
        # Derive a valid 32-byte Fernet key from an arbitrary passphrase via SHA-256.
        raw = hashlib.sha256(key.encode()).digest()
        b64_key = base64.urlsafe_b64encode(raw)
        return Fernet(b64_key)


def encrypt_token(plaintext: str) -> str:
    """Encrypt a refresh token string; returns a base64url-encoded ciphertext."""
    return _fernet().encrypt(plaintext.encode()).decode()


def decrypt_token(ciphertext: str) -> str:
    """Decrypt a refresh token ciphertext; raises InvalidToken if tampered."""
    return _fernet().decrypt(ciphertext.encode()).decode()


# ---------------------------------------------------------------------------
# Password hashing (PBKDF2-HMAC-SHA256, stdlib only)
# ---------------------------------------------------------------------------

_PBKDF2_ITERATIONS = 600_000


def hash_password(password: str) -> str:
    """Return a salted PBKDF2 hash for an email/password login."""
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode(), salt.encode(), _PBKDF2_ITERATIONS
    ).hex()
    return f"pbkdf2_sha256${_PBKDF2_ITERATIONS}${salt}${digest}"


def verify_password(password: str, stored_hash: Optional[str]) -> bool:
    """Return True when the password matches the stored PBKDF2 hash."""
    if not password or not stored_hash:
        return False
    try:
        scheme, iterations, salt, digest = stored_hash.split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        computed = hashlib.pbkdf2_hmac(
            "sha256", password.encode(), salt.encode(), int(iterations)
        ).hex()
        return hmac.compare_digest(computed, digest)
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Session cookie (HMAC-SHA256 signed, contains user_id + timestamp)
# ---------------------------------------------------------------------------

def _session_mac_key(password_hash: Optional[str]) -> bytes:
    """Signing key bound to the user's current password hash.

    When the password is set or reset, the hash changes, so every session
    token issued before the reset stops verifying.
    """
    return f"{config.SECRET_KEY}|{password_hash or ''}".encode()


def create_session_token(user_id: int) -> str:
    """Create a signed session token embedding user_id and issue timestamp."""
    import db

    password_hash = db.get_user_password_hash(user_id)
    timestamp = str(int(time.time()))
    payload = f"{user_id}:{timestamp}"
    sig = hmac.new(
        _session_mac_key(password_hash), payload.encode(), hashlib.sha256
    ).hexdigest()
    return f"{payload}.{sig}"


def verify_session_token(token: str) -> Optional[int]:
    """
    Verify token signature and expiry.
    Returns the user_id (int) on success, None on any failure.
    A token is rejected when the user's password hash changed after it was issued.
    """
    if not token or not isinstance(token, str) or "." not in token:
        return None
    try:
        payload, sig = token.rsplit(".", 1)
        user_id_str, timestamp_str = payload.split(":", 1)
        user_id = int(user_id_str)
        ts = int(timestamp_str)
    except Exception:
        return None
    try:
        import db

        expected = hmac.new(
            _session_mac_key(db.get_user_password_hash(user_id)),
            payload.encode(),
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return None
        max_age = config.SESSION_MAX_AGE_DAYS * 86400
        if time.time() - ts > max_age:
            return None
        return user_id
    except Exception:
        return None


# ---------------------------------------------------------------------------
# PKCE helpers
# ---------------------------------------------------------------------------

def _pkce_pair() -> tuple[str, str]:
    """Return (code_verifier, code_challenge) for S256 PKCE."""
    verifier = base64.urlsafe_b64encode(os.urandom(32)).rstrip(b"=").decode()
    digest = hashlib.sha256(verifier.encode()).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
    return verifier, challenge


# ---------------------------------------------------------------------------
# OAuth state cookie (short-lived, signed, stores state + verifier)
# ---------------------------------------------------------------------------

_STATE_COOKIE = "sm_oauth_state"
_STATE_MAX_AGE = 600  # 10 minutes


def build_oauth_cookie_value(state: str, verifier: str) -> str:
    """Encode issued_at + state + verifier into a signed cookie value."""
    issued_at = str(int(time.time()))
    payload = base64.urlsafe_b64encode(
        json.dumps({"state": state, "verifier": verifier}).encode()
    ).decode()
    signed_data = f"{issued_at}.{payload}"
    sig = hmac.new(
        config.SECRET_KEY.encode(), signed_data.encode(), hashlib.sha256
    ).hexdigest()
    return f"{signed_data}.{sig}"


def parse_oauth_cookie_value(value: str) -> Optional[tuple[str, str]]:
    """
    Validate and decode an OAuth state cookie.
    Returns (state, code_verifier) or None if invalid / expired.
    """
    try:
        issued_at_str, payload, sig = value.split(".", 2)
        signed_data = f"{issued_at_str}.{payload}"
        expected = hmac.new(
            config.SECRET_KEY.encode(), signed_data.encode(), hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return None
        if int(time.time()) - int(issued_at_str) > _STATE_MAX_AGE:
            return None
        data = json.loads(base64.urlsafe_b64decode(payload + "==").decode())
        return data["state"], data["verifier"]
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Build the Google authorisation URL
# ---------------------------------------------------------------------------

GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GOOGLE_USERINFO_URL = "https://www.googleapis.com/oauth2/v3/userinfo"

SCOPES = " ".join([
    "openid",
    "email",
    "profile",
    "https://www.googleapis.com/auth/gmail.send",
])


def build_authorization_url(redirect_uri: str) -> tuple[str, str]:
    """
    Build the Google OAuth authorisation URL with state and PKCE.
    Returns (url, oauth_cookie_value) — caller must set the cookie.
    """
    state = secrets.token_urlsafe(32)
    verifier, challenge = _pkce_pair()

    params = {
        "client_id": config.GMAIL_CLIENT_ID,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "scope": SCOPES,
        "access_type": "offline",
        "prompt": "consent",
        "state": state,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    url = f"{GOOGLE_AUTH_URL}?{urllib.parse.urlencode(params)}"
    cookie_value = build_oauth_cookie_value(state, verifier)
    return url, cookie_value


# ---------------------------------------------------------------------------
# Exchange code for tokens and verify identity
# ---------------------------------------------------------------------------

def exchange_code(
    code: str,
    redirect_uri: str,
    code_verifier: str,
) -> dict:
    """
    Exchange the authorisation code for tokens.
    Returns the full token response dict.
    Raises RuntimeError on HTTP error.
    """
    resp = requests.post(
        GOOGLE_TOKEN_URL,
        data={
            "client_id": config.GMAIL_CLIENT_ID,
            "client_secret": config.GMAIL_CLIENT_SECRET,
            "code": code,
            "grant_type": "authorization_code",
            "redirect_uri": redirect_uri,
            "code_verifier": code_verifier,
        },
        timeout=15,
    )
    if resp.status_code != 200:
        raise RuntimeError(
            f"Token exchange failed ({resp.status_code}): {resp.text[:300]}"
        )
    return resp.json()


def verify_id_token(id_token_str: str) -> dict:
    """
    Verify the Google ID token and return its claims dict.
    Raises ValueError if the token is invalid.
    """
    request = google_requests.Request()
    claims = google_id_token.verify_oauth2_token(
        id_token_str,
        request,
        config.GMAIL_CLIENT_ID,
    )
    if not claims.get("email_verified"):
        raise ValueError("Google account email is not verified.")
    return claims


STATE_COOKIE_NAME = _STATE_COOKIE
