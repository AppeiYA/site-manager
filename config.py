"""
config.py
---------
Central configuration for the website monitor.

Edit SITES to add/remove websites. Everything else can be tuned
via environment variables (see .env.example).
"""

import os
from dotenv import load_dotenv

load_dotenv()


# ---------------------------------------------------------------------------
# Websites to monitor
# name  -> friendly name used in reports
# url   -> full URL used for the HTTP/SSL check
# domain-> bare hostname used for the WHOIS domain-expiry check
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
# Thresholds / behaviour (overridable via environment variables)
# ---------------------------------------------------------------------------
# A response slower than this (seconds) is flagged as "slow" in reports.
SLOW_RESPONSE_THRESHOLD = float(os.getenv("SLOW_RESPONSE_THRESHOLD", "3.0"))

# HTTP request timeout (seconds).
HTTP_TIMEOUT = float(os.getenv("HTTP_TIMEOUT", "10"))

# A domain/SSL cert expiring within this many days is called out in the
# daily report (and highlighted in red).
EXPIRY_WARNING_DAYS = int(os.getenv("EXPIRY_WARNING_DAYS", "7"))

# Day of week the weekly summary report goes out. 0 = Monday ... 6 = Sunday.
WEEKLY_REPORT_DAY = int(os.getenv("WEEKLY_REPORT_DAY", "6"))  # default: Sunday

# ---------------------------------------------------------------------------
# Email / SMTP settings — all read from environment variables so no
# secrets live in source control.
# ---------------------------------------------------------------------------
SMTP_HOST = os.getenv("SMTP_HOST", "smtp.gmail.com")
SMTP_PORT = int(os.getenv("SMTP_PORT", "465"))

SMTP_USERNAME = os.getenv("SMTP_USERNAME", "akintoyepeterpemmanuel@gmail.com")
SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "")  # Gmail "App Password"
EMAIL_FROM = os.getenv("EMAIL_FROM", "akintoyepeterpemmanuel@gmail.com")
EMAIL_TO = os.getenv("EMAIL_TO", "appeimisic@gmail.com")

# Gmail API OAuth 2.0 Settings
GMAIL_CLIENT_ID = os.getenv("GMAIL_CLIENT_ID", "")
GMAIL_CLIENT_SECRET = os.getenv("GMAIL_CLIENT_SECRET", "")
GMAIL_REFRESH_TOKEN = os.getenv("GMAIL_REFRESH_TOKEN", "")
OAUTH_REDIRECT_URI = os.getenv("OAUTH_REDIRECT_URI", "https://site-manager-wdoa.onrender.com/oauth2callback")


# ---------------------------------------------------------------------------
# Storage
# ---------------------------------------------------------------------------
# Defaults to local PostgreSQL database 'site_monitor'.
# Can be overridden via DATABASE_URL environment variable.
DATABASE_URL = os.getenv("DATABASE_URL", "postgresql+psycopg2:///site_monitor")
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql+psycopg2://", 1)
elif DATABASE_URL.startswith("postgresql://"):
    DATABASE_URL = DATABASE_URL.replace("postgresql://", "postgresql+psycopg2://", 1)


# ---------------------------------------------------------------------------
# Authentication & Security
# ---------------------------------------------------------------------------
# PIN required to access the dashboard and execute actions (e.g. sending email)
ACCESS_PIN = os.getenv("ACCESS_PIN", "TraceWorKa1234$")
SECRET_KEY = os.getenv("SECRET_KEY", "site-monitor-secure-salt-key-default")
SESSION_COOKIE_NAME = "site_monitor_session"
SESSION_MAX_AGE_DAYS = int(os.getenv("SESSION_MAX_AGE_DAYS", "7"))

# ---------------------------------------------------------------------------
# Assessment Providers & Threat Intelligence (All Optional with Graceful Fallback)
# ---------------------------------------------------------------------------
def _env_bool(name: str, default: str = "false") -> bool:
    return os.getenv(name, default).strip().lower() in ("true", "1", "yes")


def _env_str(name: str, default: str = "") -> str:
    """Read a string value and strip accidental whitespace from copied keys."""
    return os.getenv(name, default).strip()


# Availability & Uptime (UptimeRobot - Keep)
UPTIMEROBOT_API_KEY = _env_str("UPTIMEROBOT_API_KEY")

# Website Performance (Google PageSpeed Insights)
PAGESPEED_API_KEY = _env_str("PAGESPEED_API_KEY")

# Malware, Reputation & Threat Detection (VirusTotal - Keep; urlscan.io & Sucuri - Optional)
VIRUSTOTAL_API_KEY = _env_str("VIRUSTOTAL_API_KEY")
URLSCAN_API_KEY = _env_str("URLSCAN_API_KEY")
SUCURI_ENABLED = _env_bool("SUCURI_ENABLED", "true")

# SSL/TLS Deep Assessment (Qualys SSL Labs - Keep)
SSLLABS_ENABLED = _env_bool("SSLLABS_ENABLED", "true")

# Vulnerability Assessment (OWASP ZAP - Optional & requires explicit authorization)
ZAP_ENABLED = _env_bool("ZAP_ENABLED", "false")
ZAP_API_URL = _env_str("ZAP_API_URL", "http://localhost:8080")
ZAP_API_KEY = _env_str("ZAP_API_KEY")
ZAP_AUTHORIZED = _env_bool("ZAP_AUTHORIZED", "false")
