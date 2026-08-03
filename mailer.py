"""
mailer.py
---------
Thin wrapper around smtplib to send an HTML email.

Gmail note: you can't use your normal Gmail password with SMTP.
Enable 2-Step Verification on the sending account, then create an
"App Password" (Google Account -> Security -> App passwords) and use
that as SMTP_PASSWORD.
"""

import os
import smtplib
from email.mime.application import MIMEApplication
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText

import config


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

    with smtplib.SMTP(config.SMTP_HOST, config.SMTP_PORT) as server:
        server.starttls()
        server.login(config.SMTP_USERNAME, config.SMTP_PASSWORD)
        server.sendmail(config.EMAIL_FROM, [to_addr], msg.as_string())

