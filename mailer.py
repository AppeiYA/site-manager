"""
mailer.py
---------
Thin wrapper around smtplib to send an HTML email.
Features dual-stack IPv4/IPv6 socket resolution to prevent 
'[Errno 101] Network is unreachable' errors on hosts/clouds without IPv6 gateways.

Gmail note: enable 2-Step Verification on the sending account, then create an
"App Password" (Google Account -> Security -> App passwords) and use that as SMTP_PASSWORD.
"""

import os
import socket
import ssl
import smtplib
from email.mime.application import MIMEApplication
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText

import config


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
        return self.context.wrap_socket(new_socket, server_hostname=self._host)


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

    # Use SSL for port 465, or STARTTLS for port 587/other
    if config.SMTP_PORT == 465:
        with RobustSMTP_SSL(config.SMTP_HOST, config.SMTP_PORT, timeout=config.HTTP_TIMEOUT) as server:
            server.login(config.SMTP_USERNAME, config.SMTP_PASSWORD)
            server.sendmail(config.EMAIL_FROM, [to_addr], msg.as_string())
    else:
        with RobustSMTP(config.SMTP_HOST, config.SMTP_PORT, timeout=config.HTTP_TIMEOUT) as server:
            server.starttls()
            server.login(config.SMTP_USERNAME, config.SMTP_PASSWORD)
            server.sendmail(config.EMAIL_FROM, [to_addr], msg.as_string())
