import os
import socket
import ssl
import smtplib
import base64
import logging
from datetime import datetime, timezone, timedelta
from email.mime.application import MIMEApplication
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText

import requests

import config
import db

logger = logging.getLogger("site_monitor_mailer")


def get_valid_access_token() -> str | None:
    """
    Retrieves a valid Gmail OAuth access_token.
    Auto-refreshes using refresh_token (from DB or config) if expired.
    """
    token_data = db.get_oauth_tokens() or {}
    access_token = token_data.get("access_token")
    expires_at = token_data.get("expires_at")
    refresh_token = token_data.get("refresh_token") or config.GMAIL_REFRESH_TOKEN
    client_id = config.GMAIL_CLIENT_ID
    client_secret = config.GMAIL_CLIENT_SECRET

    # Check if existing access_token is valid for at least 60 seconds
    now = datetime.now(timezone.utc)
    if access_token and expires_at and (expires_at.tzinfo is None or expires_at.tzinfo == timezone.utc):
        if expires_at.replace(tzinfo=timezone.utc) > now + timedelta(seconds=60):
            return access_token
    elif access_token and expires_at and expires_at > now + timedelta(seconds=60):
        return access_token

    # Attempt token refresh if refresh_token and Client ID/Secret are present
    if refresh_token and client_id and client_secret:
        try:
            logger.info("Refreshing Gmail OAuth access token...")
            res = requests.post(
                "https://oauth2.googleapis.com/token",
                data={
                    "client_id": client_id,
                    "client_secret": client_secret,
                    "refresh_token": refresh_token,
                    "grant_type": "refresh_token",
                },
                timeout=10,
            )
            if res.status_code == 200:
                data = res.json()
                new_access_token = data.get("access_token")
                expires_in = data.get("expires_in", 3600)
                if new_access_token:
                    db.save_oauth_tokens(
                        access_token=new_access_token,
                        refresh_token=refresh_token,
                        expires_in=expires_in
                    )
                    logger.info("Successfully refreshed and saved Gmail OAuth access token.")
                    return new_access_token
            else:
                logger.error(f"OAuth refresh failed ({res.status_code}): {res.text}")
        except Exception as e:
            logger.error(f"Exception while refreshing Gmail OAuth token: {e}")

    return None


def send_via_gmail_api(
    subject: str,
    html_body: str,
    to_addr: str,
    attachment_path: str | None,
    access_token: str
) -> None:
    """Send email via Google Gmail REST API v1 using base64 URL-encoded MIME message."""
    msg = MIMEMultipart("mixed")
    msg["Subject"] = subject
    msg["From"] = config.EMAIL_FROM
    msg["To"] = to_addr
    msg.attach(MIMEText(html_body, "html"))

    if attachment_path and os.path.exists(attachment_path):
        filename = os.path.basename(attachment_path)
        with open(attachment_path, "rb") as f:
            part = MIMEApplication(f.read(), Name=filename)
        part['Content-Disposition'] = f'attachment; filename="{filename}"'
        msg.attach(part)

    raw_bytes = base64.urlsafe_b64encode(msg.as_bytes()).decode("ascii")
    url = "https://gmail.googleapis.com/gmail/v1/users/me/messages/send"
    headers = {
        "Authorization": f"Bearer {access_token}",
        "Content-Type": "application/json"
    }

    res = requests.post(url, headers=headers, json={"raw": raw_bytes}, timeout=20)
    if res.status_code in (200, 201):
        logger.info(f"Email successfully sent via Gmail API to {to_addr}")
        return
    else:
        raise RuntimeError(f"Gmail API error ({res.status_code}): {res.text}")


def _connect_socket(host: str, port: int, timeout: float = 15.0) -> socket.socket:
    """Connects to host:port prioritizing IPv4."""
    if timeout is None or not isinstance(timeout, (int, float)):
        timeout = 15.0
        
    try:
        infos = socket.getaddrinfo(host, port, socket.AF_UNSPEC, socket.SOCK_STREAM)
    except socket.gaierror:
        infos = [(socket.AF_INET, socket.SOCK_STREAM, 6, '', (host, port))]

    infos_v4 = [i for i in infos if i[0] == socket.AF_INET]
    infos_v6 = [i for i in infos if i[0] == socket.AF_INET6]
    ordered_infos = infos_v4 + infos_v6

    last_exc = None
    for family, socktype, proto, _, sockaddr in ordered_infos:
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
            continue

    if last_exc:
        raise last_exc
    raise RuntimeError(f"Could not connect to {host}:{port}")


class RobustSMTP(smtplib.SMTP):
    """SMTP client using robust dual-stack IPv4 socket fallback."""
    def _get_socket(self, host, port, timeout):
        return _connect_socket(host, port, timeout)


class RobustSMTP_SSL(smtplib.SMTP_SSL):
    """SMTP_SSL client using robust dual-stack IPv4 socket fallback."""
    def _get_socket(self, host, port, timeout):
        new_socket = _connect_socket(host, port, timeout)
        ctx = self.context or ssl.create_default_context()
        return ctx.wrap_socket(new_socket, server_hostname=self._host)


def _send_with_port(config_port: int, host: str, user: str, pwd: str, from_addr: str, to_addr: str, msg: MIMEMultipart):
    if config_port == 465:
        with RobustSMTP_SSL(host, config_port, timeout=config.HTTP_TIMEOUT) as server:
            server.login(user, pwd)
            server.sendmail(from_addr, [to_addr], msg.as_string())
    else:
        with RobustSMTP(host, config_port, timeout=config.HTTP_TIMEOUT) as server:
            server.starttls()
            server.login(user, pwd)
            server.sendmail(from_addr, [to_addr], msg.as_string())


def send_email(
    subject: str,
    html_body: str,
    to: str | None = None,
    attachment_path: str | None = None
) -> None:
    to_addr = to or config.EMAIL_TO

    # 1. Try Gmail API with OAuth 2.0 first
    access_token = get_valid_access_token()
    if access_token:
        try:
            send_via_gmail_api(subject, html_body, to_addr, attachment_path, access_token)
            return
        except Exception as oauth_err:
            logger.warning(f"Gmail OAuth API dispatch failed: {oauth_err}. Falling back to SMTP...")

    # 2. Fallback to standard SMTP if configured
    if not config.SMTP_USERNAME or not config.SMTP_PASSWORD:
        raise RuntimeError(
            "Neither valid Gmail OAuth tokens nor SMTP_USERNAME/SMTP_PASSWORD credentials are set. "
            "Please perform Gmail OAuth login on the dashboard or set environment variables."
        )

    msg = MIMEMultipart("mixed")
    msg["Subject"] = subject
    msg["From"] = config.EMAIL_FROM
    msg["To"] = to_addr
    msg.attach(MIMEText(html_body, "html"))

    if attachment_path and os.path.exists(attachment_path):
        filename = os.path.basename(attachment_path)
        with open(attachment_path, "rb") as f:
            part = MIMEApplication(f.read(), Name=filename)
        part['Content-Disposition'] = f'attachment; filename="{filename}"'
        msg.attach(part)

    target_port = config.SMTP_PORT
    try:
        _send_with_port(target_port, config.SMTP_HOST, config.SMTP_USERNAME, config.SMTP_PASSWORD, config.EMAIL_FROM, to_addr, msg)
    except Exception as first_err:
        if target_port != 465:
            logger.warning(f"Primary SMTP port {target_port} failed ({first_err}). Attempting fallback to Port 465 (SSL)...")
            try:
                _send_with_port(465, config.SMTP_HOST, config.SMTP_USERNAME, config.SMTP_PASSWORD, config.EMAIL_FROM, to_addr, msg)
                logger.info("Email successfully dispatched via fallback Port 465 (SSL)!")
                return
            except Exception as fallback_err:
                raise RuntimeError(f"SMTP dispatch failed on port {target_port} ({first_err}) and fallback port 465 ({fallback_err})")
        else:
            raise first_err

