"""
mailer.py
---------
Email dispatch via Gmail API (OAuth 2.0) with SMTP fallback for scheduled
reports only.

Changes in this release
-----------------------
- GMAIL_REFRESH_TOKEN env fallback removed.  Tokens come from the DB only.
- send_email() accepts an optional sender_user_id.  When provided, that
  user's token is used (manual sends use the signed-in user).  When absent,
  the first active admin's token is used (scheduled sends).
- From: header is set to the actual sending account's email, not EMAIL_FROM.
- Refresh tokens are decrypted in db.get_oauth_tokens(); mailer never sees
  the ciphertext.
"""

import os
import socket
import ssl
import smtplib
import base64
import logging
from datetime import datetime, timedelta, timezone
from email.mime.application import MIMEApplication
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from typing import Optional

import requests

import config
import db

logger = logging.getLogger("site_monitor_mailer")


# ---------------------------------------------------------------------------
# Token management
# ---------------------------------------------------------------------------

def get_valid_access_token(user_id: Optional[int] = None) -> Optional[tuple[str, str]]:
    """
    Return (access_token, sender_email) for the given user (or the first admin
    if user_id is None), refreshing the access token if it is about to expire.

    Returns None if no usable token exists.
    """
    # Resolve which user to send as
    if user_id is not None:
        token_data = db.get_oauth_tokens(user_id)
        user = db.get_user_by_id(user_id)
        sender_email = user["email"] if user else config.EMAIL_FROM
    else:
        sender_user, token_data = db.get_sender_user_and_token()
        if sender_user:
            user_id = sender_user["id"]
            sender_email = sender_user["email"]
        else:
            sender_email = config.EMAIL_FROM

    if not token_data:
        return None

    access_token = token_data.get("access_token")
    expires_at = token_data.get("expires_at")
    refresh_token = token_data.get("refresh_token")  # already decrypted by db layer

    # Use existing access token if still valid for 60+ seconds
    now = datetime.now(timezone.utc)
    if access_token and expires_at:
        exp = expires_at
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        if exp > now + timedelta(seconds=60):
            return access_token, sender_email

    # Attempt refresh
    if refresh_token and config.GMAIL_CLIENT_ID and config.GMAIL_CLIENT_SECRET:
        try:
            logger.info("Refreshing Gmail OAuth access token for user_id=%s…", user_id)
            res = requests.post(
                "https://oauth2.googleapis.com/token",
                data={
                    "client_id": config.GMAIL_CLIENT_ID,
                    "client_secret": config.GMAIL_CLIENT_SECRET,
                    "refresh_token": refresh_token,
                    "grant_type": "refresh_token",
                },
                timeout=10,
            )
            if res.status_code == 200:
                data = res.json()
                new_token = data.get("access_token")
                new_expires = data.get("expires_in", 3600)
                if new_token and user_id is not None:
                    db.update_access_token(user_id, new_token, new_expires)
                    logger.info("Token refreshed for user_id=%s.", user_id)
                    return new_token, sender_email
            else:
                error_code = None
                try:
                    error_code = res.json().get("error")
                except Exception:
                    error_code = None
                logger.error(
                    "OAuth refresh failed (%s, error=%s): %s",
                    res.status_code,
                    error_code,
                    res.text[:200],
                )
                if error_code == "invalid_grant" and user_id is not None:
                    logger.warning(
                        "Revoking OAuth tokens for user_id=%s due to invalid_grant.",
                        user_id,
                    )
                    db.revoke_oauth_tokens(user_id)
        except Exception as exc:
            logger.error("Exception refreshing token: %s", exc)

    return None


# ---------------------------------------------------------------------------
# Gmail API send
# ---------------------------------------------------------------------------

def send_via_gmail_api(
    subject: str,
    html_body: str,
    to_addr: str,
    attachment_path: Optional[str],
    access_token: str,
    from_addr: str,
) -> None:
    msg = MIMEMultipart("mixed")
    msg["Subject"] = subject
    msg["From"] = from_addr
    msg["To"] = to_addr
    msg.attach(MIMEText(html_body, "html"))

    if attachment_path and os.path.exists(attachment_path):
        filename = os.path.basename(attachment_path)
        with open(attachment_path, "rb") as fh:
            part = MIMEApplication(fh.read(), Name=filename)
        part["Content-Disposition"] = f'attachment; filename="{filename}"'
        msg.attach(part)

    raw = base64.urlsafe_b64encode(msg.as_bytes()).decode("ascii")
    res = requests.post(
        "https://gmail.googleapis.com/gmail/v1/users/me/messages/send",
        headers={
            "Authorization": f"Bearer {access_token}",
            "Content-Type": "application/json",
        },
        json={"raw": raw},
        timeout=20,
    )
    if res.status_code in (200, 201):
        logger.info("Email sent via Gmail API to %s from %s.", to_addr, from_addr)
        return
    raise RuntimeError(f"Gmail API error ({res.status_code}): {res.text[:300]}")


# ---------------------------------------------------------------------------
# SMTP helpers (fallback for scheduled reports only)
# ---------------------------------------------------------------------------

def _connect_socket(host: str, port: int, timeout: float = 15.0) -> socket.socket:
    if not isinstance(timeout, (int, float)):
        timeout = 15.0
    try:
        infos = socket.getaddrinfo(host, port, socket.AF_UNSPEC, socket.SOCK_STREAM)
    except socket.gaierror:
        infos = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (host, port))]

    ordered = [i for i in infos if i[0] == socket.AF_INET] + [
        i for i in infos if i[0] == socket.AF_INET6
    ]
    last_exc: Optional[Exception] = None
    for family, socktype, proto, _, sockaddr in ordered:
        try:
            sock = socket.socket(family, socktype, proto)
            sock.settimeout(timeout)
            sock.connect(sockaddr)
            return sock
        except Exception as exc:
            last_exc = exc
            try:
                sock.close()
            except Exception:
                pass
    raise last_exc or RuntimeError(f"Could not connect to {host}:{port}")


class _RobustSMTP(smtplib.SMTP):
    def _get_socket(self, host, port, timeout):
        return _connect_socket(host, port, timeout)


class _RobustSMTP_SSL(smtplib.SMTP_SSL):
    def _get_socket(self, host, port, timeout):
        raw = _connect_socket(host, port, timeout)
        ctx = self.context or ssl.create_default_context()
        return ctx.wrap_socket(raw, server_hostname=self._host)


def _smtp_send(port, host, user, pwd, from_addr, to_addr, msg):
    if port == 465:
        with _RobustSMTP_SSL(host, port, timeout=config.HTTP_TIMEOUT) as srv:
            srv.login(user, pwd)
            srv.sendmail(from_addr, [to_addr], msg.as_string())
    else:
        with _RobustSMTP(host, port, timeout=config.HTTP_TIMEOUT) as srv:
            srv.starttls()
            srv.login(user, pwd)
            srv.sendmail(from_addr, [to_addr], msg.as_string())


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def send_email(
    subject: str,
    html_body: str,
    to: Optional[str] = None,
    attachment_path: Optional[str] = None,
    sender_user_id: Optional[int] = None,
) -> None:
    """
    Send an email.

    sender_user_id — use this user's Gmail OAuth token (manual send from the
                     signed-in user).  If None, use the first active admin's
                     token (scheduled send).

    Falls back to SMTP only for scheduled sends (sender_user_id is None) and
    only when SMTP_USERNAME + SMTP_PASSWORD are configured.
    """
    to_addr = to or config.EMAIL_TO
    is_manual = sender_user_id is not None

    # 1. Try Gmail API
    result = get_valid_access_token(sender_user_id)
    if result:
        access_token, from_addr = result
        try:
            send_via_gmail_api(subject, html_body, to_addr, attachment_path, access_token, from_addr)
            return
        except Exception as exc:
            logger.warning("Gmail API send failed: %s.", exc)
            if is_manual:
                # For manual sends, do not silently fall through to SMTP — the
                # user expects their own account to send.
                raise RuntimeError(
                    f"Gmail API send failed: {exc}. "
                    "Check your Gmail permission on the dashboard."
                ) from exc

    # 2. SMTP fallback (scheduled / no OAuth token available)
    if is_manual:
        raise RuntimeError(
            "No Gmail OAuth token found. Please sign in with Google and grant "
            "Gmail permission before sending email."
        )

    if not config.SMTP_USERNAME or not config.SMTP_PASSWORD:
        raise RuntimeError(
            "No Gmail OAuth token and no SMTP credentials configured. "
            "Sign in and grant Gmail permission on the dashboard."
        )

    from_addr = config.EMAIL_FROM or config.SMTP_USERNAME
    msg = MIMEMultipart("mixed")
    msg["Subject"] = subject
    msg["From"] = from_addr
    msg["To"] = to_addr
    msg.attach(MIMEText(html_body, "html"))

    if attachment_path and os.path.exists(attachment_path):
        filename = os.path.basename(attachment_path)
        with open(attachment_path, "rb") as fh:
            part = MIMEApplication(fh.read(), Name=filename)
        part["Content-Disposition"] = f'attachment; filename="{filename}"'
        msg.attach(part)

    target_port = config.SMTP_PORT
    try:
        _smtp_send(target_port, config.SMTP_HOST, config.SMTP_USERNAME, config.SMTP_PASSWORD, from_addr, to_addr, msg)
        logger.info("Email sent via SMTP fallback to %s.", to_addr)
    except Exception as first_err:
        if target_port != 465:
            logger.warning("SMTP port %d failed; trying port 465…", target_port)
            try:
                _smtp_send(465, config.SMTP_HOST, config.SMTP_USERNAME, config.SMTP_PASSWORD, from_addr, to_addr, msg)
                return
            except Exception as fallback_err:
                raise RuntimeError(
                    f"SMTP failed on port {target_port} ({first_err}) "
                    f"and fallback port 465 ({fallback_err})"
                ) from fallback_err
        raise first_err
