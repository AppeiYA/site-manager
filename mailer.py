"""
mailer.py
---------
Thin wrapper around smtplib to send an HTML email.
Features dual-stack IPv4/IPv6 socket resolution and automatic Port 465 (SSL) fallback
to bypass cloud host (Render/AWS) firewall blocks on port 587.

Gmail note: enable 2-Step Verification on the sending account, then create an
"App Password" (Google Account -> Security -> App passwords) and use that as SMTP_PASSWORD.
"""

import os
import socket
import ssl
import smtplib
import logging
from email.mime.application import MIMEApplication
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText

import config

logger = logging.getLogger("site_monitor_mailer")


def _connect_socket(host: str, port: int, timeout: float = 15.0) -> socket.socket:
    """
    Connects to host:port prioritizing IPv4 to prevent '[Errno 101] Network is unreachable'
    failures when IPv6 DNS resolution occurs on hosts without an active IPv6 default gateway.
    """
    if timeout is None or not isinstance(timeout, (int, float)):
        timeout = 15.0
        
    try:
        infos = socket.getaddrinfo(host, port, socket.AF_UNSPEC, socket.SOCK_STREAM)
    except socket.gaierror:
        infos = [(socket.AF_INET, socket.SOCK_STREAM, 6, '', (host, port))]

    # Prioritize IPv4 over IPv6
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
    if not config.SMTP_USERNAME or not config.SMTP_PASSWORD:
        raise RuntimeError(
            "SMTP_USERNAME / SMTP_PASSWORD are not set. "
            "Set them as environment variables before sending mail."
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

    # Attempt configured port (e.g. 465 or 587)
    target_port = config.SMTP_PORT
    try:
        _send_with_port(target_port, config.SMTP_HOST, config.SMTP_USERNAME, config.SMTP_PASSWORD, config.EMAIL_FROM, to_addr, msg)
    except Exception as first_err:
        # Render & Cloud providers block outbound 587 by default; fallback to 465 SSL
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
