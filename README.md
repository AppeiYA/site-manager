# Site Monitor Control Center

Monitors a list of websites for uptime, SSL/domain expiry, performance, DNS
health, threat reputation, and security posture. Results are stored in
PostgreSQL, shown on a live dashboard, and emailed as daily/weekly PDF reports.

---

## Authentication

**Google OAuth 2.0 is the only login mechanism.** PIN login has been removed.

- Sign in with the Google account listed as `ADMIN_EMAIL` on first use.
  That account becomes the first admin automatically.
- An admin must add further accounts before they can sign in.
- Deactivating a user ends their access immediately.
- OAuth state and PKCE are verified on every callback.
- Refresh tokens are encrypted at rest (Fernet/AES-128) using `TOKEN_ENCRYPTION_KEY`.

---

## Google Cloud Console setup (required before first deploy)

1. Go to [console.cloud.google.com](https://console.cloud.google.com) and
   create a project (or reuse one).
2. Enable the **Gmail API**: APIs & Services → Library → Gmail API → Enable.
3. Create OAuth credentials: APIs & Services → Credentials → Create
   Credentials → OAuth 2.0 Client ID.
   - Application type: **Web application**.
   - Authorised redirect URIs — add both:
     - `http://localhost:8000/oauth2callback` (local dev)
     - `https://<your-render-host>/oauth2callback` (production)
4. Copy the **Client ID** and **Client Secret** into your environment.
5. Configure the OAuth consent screen:
   - User type: **Internal** (if using Google Workspace) or **External**.
   - Scopes to add: `openid`, `email`, `profile`,
     `https://www.googleapis.com/auth/gmail.send`.
   - If External and in test mode, add your Gmail address as a test user.

---

## Environment variables

### Required — the app refuses to start without these

| Variable               | Description                                                                                                                                           |
| ---------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- |
| `SECRET_KEY`           | Random string ≥ 32 chars. Signs session cookies. Generate: `python -c "import secrets; print(secrets.token_hex(32))"`                                 |
| `TOKEN_ENCRYPTION_KEY` | Fernet key for encrypting OAuth refresh tokens. Generate: `python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"` |
| `ADMIN_EMAIL`          | Google account email of the first admin. Created automatically on first sign-in.                                                                      |
| `ALLOWED_EMAILS`       | Comma-separated additional Google accounts; each is added as a member on first sign-in.                                                               |
| `GMAIL_CLIENT_ID`      | From Google Cloud Console OAuth 2.0 credentials.                                                                                                      |
| `GMAIL_CLIENT_SECRET`  | From Google Cloud Console OAuth 2.0 credentials.                                                                                                      |

### Optional but recommended

| Variable                          | Description                                                                                                                     |
| --------------------------------- | ------------------------------------------------------------------------------------------------------------------------------- |
| `OAUTH_REDIRECT_URI`              | Full callback URL registered in Google Cloud Console. Defaults to auto-detected. Must match exactly what Google has registered. |
| `DATABASE_URL`                    | PostgreSQL connection string. Defaults to `postgresql+psycopg2:///site_monitor`.                                                |
| `EMAIL_TO`                        | Report recipient email address.                                                                                                 |
| `SMTP_USERNAME` / `SMTP_PASSWORD` | SMTP fallback for scheduled reports when OAuth is unavailable.                                                                  |
| `ADMIN_EMAIL`                     | (Also required above.)                                                                                                          |

See `.env.example` for the full list including assessment provider keys.

---

## Local setup

```bash
cd site_monitor
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt

cp .env.example .env
# Edit .env — fill in SECRET_KEY, TOKEN_ENCRYPTION_KEY, ADMIN_EMAIL,
# GMAIL_CLIENT_ID, GMAIL_CLIENT_SECRET, OAUTH_REDIRECT_URI

# Run database migrations (creates the schema on a fresh DB)
alembic upgrade head

# Start the dashboard
uvicorn app:app --reload
```

Open http://localhost:8000 and click **Continue with Google**. Sign in with
`ADMIN_EMAIL`. The app creates the admin record, issues a session, and shows
the dashboard.

---

## Database migrations (Alembic)

Migrations live in `alembic/versions/`. Always run before deploying a new
release:

```bash
alembic upgrade head
```

To generate a new migration after changing a model:

```bash
alembic revision --autogenerate -m "describe the change"
```

**Do not rely on `create_all` in production** — it cannot alter existing
tables. Alembic is the only safe upgrade path. SQLite (dev/test only) still
uses `create_all` via `ALLOW_SQLITE_FALLBACK=1`.

---

## Render deployment

### What to set in Render's Environment tab before deploying

| Variable               | Value                                                  |
| ---------------------- | ------------------------------------------------------ |
| `SECRET_KEY`           | 64-char random hex string                              |
| `TOKEN_ENCRYPTION_KEY` | Fernet key (see above)                                 |
| `ADMIN_EMAIL`          | Your Gmail address                                     |
| `GMAIL_CLIENT_ID`      | From Google Cloud Console                              |
| `GMAIL_CLIENT_SECRET`  | From Google Cloud Console                              |
| `OAUTH_REDIRECT_URI`   | `https://<your-render-host>/oauth2callback`            |
| `DATABASE_URL`         | Auto-set by Render from the linked PostgreSQL instance |
| `EMAIL_TO`             | Report recipient                                       |
| `AUTO_SEND_EMAIL`      | `1`                                                    |
| `DAILY_RUN_HOUR_UTC`   | Hour to run (default `20`)                             |

The build command in `render.yaml` runs `alembic upgrade head` automatically on
every deploy.

### Existing token

The migration (`0001`) deletes any old unencrypted shared token row.
After deploying, go to **your profile → Reconnect Gmail** to re-grant
Gmail permission.

---

## Comprehensive assessments

| Category         | Providers                      | What is checked                                    |
| ---------------- | ------------------------------ | -------------------------------------------------- |
| Availability     | UptimeRobot                    | Uptime ratios, response times, downtime logs       |
| Performance      | Google PageSpeed Insights      | Lighthouse score, Core Web Vitals, page weight     |
| DNS              | Native dnspython               | A/AAAA/MX/NS/TXT/SOA, DNSSEC, SPF/DMARC/DKIM       |
| SSL/TLS          | Native TLS + Qualys SSL Labs   | Expiry, chain, protocol support, Heartbleed/POODLE |
| HTTP security    | Native HTTP client             | CSP, HSTS, security headers, sensitive path probes |
| Threat / malware | VirusTotal, urlscan.io, Sucuri | Multi-vendor reputation, blacklists                |
| Technology       | Native fingerprinting          | CMS, server, CDN, analytics detection              |
| Vulnerability    | OWASP ZAP (opt-in)             | Authorized active/passive scan findings            |

Composite score weights: Availability 25% · Security 25% · DNS 15% · TLS 15%
· Threat 10% · Performance 10%.

### SSRF protection

All outbound URLs are validated in `core/security.py` before any HTTP request:
private/loopback/link-local/cloud-metadata ranges are blocked, every redirect
hop is re-validated, and DNS rebinding is prevented.

---

## User roles

| Action                 | Member | Admin |
| ---------------------- | ------ | ----- |
| View dashboard         | ✅     | ✅    |
| Run checks             | ✅     | ✅    |
| View sites             | ✅     | ✅    |
| Add / delete sites     | ❌     | ✅    |
| Apply overrides        | ✅     | ✅    |
| Send email reports     | ✅     | ✅    |
| Manage users (Phase 2) | ❌     | ✅    |

---

## Running tests

```bash
source venv/bin/activate
pytest tests/ -q
```

Tests use SQLite (via `ALLOW_SQLITE_FALLBACK=1` set in `tests/conftest.py`) and
do not require a live database or Google credentials.

---

## Files

| File                  | Purpose                                       |
| --------------------- | --------------------------------------------- |
| `app.py`              | FastAPI application, routes, middleware       |
| `auth.py`             | OAuth 2.0 / PKCE / session token helpers      |
| `config.py`           | Settings + startup validation                 |
| `db.py`               | SQLAlchemy models, queries                    |
| `checks.py`           | HTTP / SSL / WHOIS check functions            |
| `mailer.py`           | Gmail API and SMTP email dispatch             |
| `report.py`           | HTML email body builders                      |
| `pdf_report.py`       | PDF report generator                          |
| `run_daily.py`        | CLI entry point: checks + assessments + email |
| `scheduler.py`        | Alternative always-on scheduler               |
| `assessments/`        | Pluggable assessment adapters                 |
| `core/security.py`    | SSRF-safe URL validation                      |
| `core/http_client.py` | Retry/backoff + rate limiting                 |
| `alembic/`            | Database migrations                           |
