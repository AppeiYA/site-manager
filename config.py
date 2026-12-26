"""
config.py
---------
Central configuration for the website monitor.

All secrets must be provided via environment variables.  The application
refuses to start if any required variable is missing or too weak.
"""

import os
import sys
from dotenv import load_dotenv

load_dotenv()


# ---------------------------------------------------------------------------
# Websites to monitor (seeded into the DB on first run if the table is empty)
# ---------------------------------------------------------------------------
SITES = [
    {"name": "Adeajala Ministries", "url": "https://adeajalaministries.org", "domain": "adeajalaministries.org"},
    {"name": "Demmy Build Mart", "url": "https://demmybuildmart.com", "domain": "demmybuildmart.com"},
    {"name": "TKS Pharmacy", "url": "https://tksrx.com", "domain": "tksrx.com"},
    {"name": "D Insight Apparel", "url": "https://dinsightapparel.com", "domain": "dinsightapparel.com"},
    {"name": "COGI Service Solution", "url": "https://cogiservicesolution.org", "domain": "cogiservicesolution.org"},
    {"name": "Healing Hands Assisted Living", "url": "https://healinghandsassistedliving.org", "domain": "healinghandsassistedliving.org"},
    {"name": "Member Staffing", "url": "https://memberstaffing.com", "domain": "memberstaffing.com"},
    {"name": "Eserick Wellness", "url": "https://eserickprimarycare.com", "domain": "eserickprimarycare.com"},
    {"name": "Shalom Global Medical Missions", "url": "https://shalomglobalmedicalmission.org", "domain": "shalomglobalmedicalmission.org"},
    {"name": "Damola Tolulope Hospital", "url": "https://damolatolulopehospital.org", "domain": "damolatolulopehospital.org"},
    {"name": "Allotropes", "url": "https://www.allotropesconsulting.com", "domain": "allotropesconsulting.com"},
    {"name": "Evergreen and Compassionate Home Care", "url": "https://ecompassionatecare.com", "domain": "ecompassionatecare.com"},
    {"name": "TraceWorka", "url": "https://traceworka.ng", "domain": "traceworka.ng"},
    {"name": "TechTrace", "url": "https://techtracenigeria.com.ng", "domain": "techtracenigeria.com.ng"},
    {"name": "Platinum Sapphire", "url": "https://platinumsapphireautogas.com", "domain": "platinumsapphireautogas.com"},
    {"name": "Nicodemus", "url": "https://nicodemusmissionsinternational.org", "domain": "nicodemusmissionsinternational.org"},
    {"name": "Healing Hands", "url": "https://healinghandsathome.org", "domain": "healinghandsathome.org"},
    {"name": "Amazing Love", "url": "https://amazinglovehomehealth.com", "domain": "amazinglovehomehealth.com"},
    {"name": "Skye Legend Services", "url": "https://skylegendservices.co.uk", "domain": "skylegendservices.co.uk"},
]

# ---------------------------------------------------------------------------
# Thresholds / behaviour
# ---------------------------------------------------------------------------
SLOW_RESPONSE_THRESHOLD = float(os.getenv("SLOW_RESPONSE_THRESHOLD", "3.0"))
HTTP_TIMEOUT = float(os.getenv("HTTP_TIMEOUT", "10"))
EXPIRY_WARNING_DAYS = int(os.getenv("EXPIRY_WARNING_DAYS", "7"))
WEEKLY_REPORT_DAY = int(os.getenv("WEEKLY_REPORT_DAY", "6"))  # 0=Mon … 6=Sun

# ---------------------------------------------------------------------------
# Email / SMTP
# ---------------------------------------------------------------------------
SMTP_HOST = os.getenv("SMTP_HOST", "smtp.gmail.com")
SMTP_PORT = int(os.getenv("SMTP_PORT", "465"))
SMTP_USERNAME = os.getenv("SMTP_USERNAME", "")
SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "")
EMAIL_FROM = os.getenv("EMAIL_FROM", "")
EMAIL_TO = os.getenv("EMAIL_TO", "")

# Gmail OAuth 2.0
GMAIL_CLIENT_ID = os.getenv("GMAIL_CLIENT_ID", "")
GMAIL_CLIENT_SECRET = os.getenv("GMAIL_CLIENT_SECRET", "")
OAUTH_REDIRECT_URI = os.getenv("OAUTH_REDIRECT_URI", "")

# ---------------------------------------------------------------------------
# Storage
# ---------------------------------------------------------------------------
DATABASE_URL = os.getenv("DATABASE_URL", "postgresql+psycopg2:///site_monitor")
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql+psycopg2://", 1)
elif DATABASE_URL.startswith("postgresql://"):
    DATABASE_URL = DATABASE_URL.replace("postgresql://", "postgresql+psycopg2://", 1)

# ---------------------------------------------------------------------------
# Authentication & Security
# ---------------------------------------------------------------------------
SECRET_KEY = os.getenv("SECRET_KEY", "")
# 256-bit Fernet key for encrypting OAuth refresh tokens at rest.
# Generate with: python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
TOKEN_ENCRYPTION_KEY = os.getenv("TOKEN_ENCRYPTION_KEY", "")
SESSION_COOKIE_NAME = "sm_session"
SESSION_MAX_AGE_DAYS = int(os.getenv("SESSION_MAX_AGE_DAYS", "7"))

# First admin — seeded from these values on startup (Google or email/password login).
ADMIN_EMAIL = os.getenv("ADMIN_EMAIL", "")
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "")
ALLOWED_EMAILS = {
    email.strip().lower()
    for email in os.getenv("ALLOWED_EMAILS", "").split(",")
    if email.strip()
}

# ---------------------------------------------------------------------------
# Assessment providers
# ---------------------------------------------------------------------------
def _env_bool(name: str, default: str = "false") -> bool:
    return os.getenv(name, default).strip().lower() in ("true", "1", "yes")


def _env_str(name: str, default: str = "") -> str:
    return os.getenv(name, default).strip()


UPTIMEROBOT_API_KEY = _env_str("UPTIMEROBOT_API_KEY")
PAGESPEED_API_KEY = _env_str("PAGESPEED_API_KEY")
VIRUSTOTAL_API_KEY = _env_str("VIRUSTOTAL_API_KEY")
URLSCAN_API_KEY = _env_str("URLSCAN_API_KEY")
SUCURI_ENABLED = _env_bool("SUCURI_ENABLED", "true")
SSLLABS_ENABLED = _env_bool("SSLLABS_ENABLED", "true")
ZAP_ENABLED = _env_bool("ZAP_ENABLED", "false")
ZAP_API_URL = _env_str("ZAP_API_URL", "http://localhost:8080")
ZAP_API_KEY = _env_str("ZAP_API_KEY")
ZAP_AUTHORIZED = _env_bool("ZAP_AUTHORIZED", "false")


# ---------------------------------------------------------------------------
# Startup validation — called once from app.py lifespan and from run_daily.py
# ---------------------------------------------------------------------------
_REQUIRED: list[tuple[str, str, int]] = [
    # (config attr, env var name, min length)
    ("SECRET_KEY",          "SECRET_KEY",          32),
    ("TOKEN_ENCRYPTION_KEY","TOKEN_ENCRYPTION_KEY", 32),
    ("ADMIN_EMAIL",         "ADMIN_EMAIL",           5),
    ("ADMIN_PASSWORD",      "ADMIN_PASSWORD",        8),
    ("GMAIL_CLIENT_ID",     "GMAIL_CLIENT_ID",       10),
    ("GMAIL_CLIENT_SECRET", "GMAIL_CLIENT_SECRET",   5),
]


def validate_required_env() -> None:
    """Raise RuntimeError listing every missing or weak required variable."""
    missing = []
    for attr, env_var, min_len in _REQUIRED:
        value = globals().get(attr, "")
        if not value or len(value) < min_len:
            missing.append(
                f"  {env_var} — missing or too short (need >= {min_len} chars)"
            )
    if missing:
        lines = "\n".join(missing)
        raise RuntimeError(
            f"Application cannot start. Set these environment variables:\n{lines}\n\n"
            "See .env.example for instructions."
        )
