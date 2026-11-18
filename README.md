# Website Monitor

Monitors a list of websites daily for:
1. **Uptime / activity** — is it responding, and how fast (HTTP check)
2. **Domain expiry** — WHOIS lookup on the registration
3. **SSL expiry** — TLS certificate `notAfter` date
4. **Health & security posture** — availability, performance, DNS,
   TLS, technology fingerprinting, threat intelligence, and vulnerability
   findings (see [Comprehensive assessments](#comprehensive-website-assessments))

It stores every check in a database, emails a **daily report**
(today's issues + anything expiring within `EXPIRY_WARNING_DAYS`,
highlighted in red) to `traceworka@gmail.com`, and emails a **weekly
summary** of all sites once a week. The dashboard exposes the full
assessment matrix and an on-demand assessment runner.

## Files

| File           | Purpose                                              |
|----------------|-------------------------------------------------------|
| `config.py`    | Site list + all tunable settings                      |
| `checks.py`    | HTTP / SSL / WHOIS check functions                     |
| `db.py`        | SQLAlchemy models + storage (SQLite or Postgres)       |
| `report.py`    | Builds the daily/weekly HTML email bodies              |
| `mailer.py`    | Sends the email via SMTP                               |
| `run_daily.py` | **Main entry point** — checks + assessments + daily email (+ weekly email on the configured day) |
| `run_weekly.py`| Optional standalone weekly-only entry point            |
| `scheduler.py` | Alternative: an always-on process that self-schedules  |
| `assessments/` | Pluggable health, performance, DNS, TLS, threat, and vulnerability adapters |
| `core/security.py` | SSRF-safe URL validation and size-limited HTTP client       |
| `core/http_client.py` | Retry/backoff + provider rate limiting for external APIs |

## Comprehensive website assessments

Every daily run (and every on-demand run from the dashboard) executes the
following categories concurrently. Providers that are not configured return
`not_assessed` and are excluded from the score instead of being counted as
healthy.

| Category | Providers | What is checked |
|----------|-----------|-----------------|
| Availability | UptimeRobot | Monitor status, 24h/7d/30d uptime ratios, response times, downtime logs |
| Performance | Google PageSpeed Insights | Lighthouse score, LCP/FCP/CLS/TBT/TTFB, page weight, request count, optimization advice |
| DNS | Native dnspython | A/AAAA/CNAME/MX/NS/TXT/SOA, DNSSEC presence, SPF/DMARC/DKIM, nameserver consistency |
| SSL/TLS | Native TLS + Qualys SSL Labs | Certificate expiry/chain, TLS 1.0–1.3 negotiation, weak ciphers, letter grade, Heartbleed/POODLE checks |
| HTTP security | Native HTTP client | CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, cookie flags, HTTPS enforcement, sensitive path probes |
| Threat / malware | VirusTotal (primary), urlscan.io / Sucuri (optional) | Multi-vendor reputation, browser verdicts, blacklists, defacement/malware indicators |
| Technology | Native fingerprinting | CMS, server, language, frontend framework, CDN, analytics fingerprints |
| Vulnerability | OWASP ZAP (opt-in) | Passive alerts and **authorized** active-scan results, classified into XSS/SQLi/cookie/info-disclosure findings |

Each category receives a 0–100 score. The composite score is weighted:

```
Availability 25% · Security 25% · DNS 15% · TLS 15% · Threat 10% · Performance 10%
```

HTTP security (60%) and vulnerability findings (40%) are combined into one
`security` score so the same control area is not double-counted. Technology
detection is informational and never affects the health score.

### API endpoints

All endpoints require the dashboard session cookie, `X-Access-Pin`, or a
Bearer PIN.

| Method | Path | Purpose |
|--------|------|---------|
| `GET` | `/api/assessments` | Latest assessment for every assessed site |
| `GET` | `/api/assessments/{site_name}` | Full category breakdown and findings for one site |
| `GET` | `/api/assessments/{site_name}/history?limit=30` | Historical score snapshots for trends |
| `POST` | `/api/assessments/run` | Run all assessments in the background |
| `POST` | `/api/assessments/run?site_name=TraceWorka` | Run one site in the background |

### Provider configuration

All provider keys are optional and read from `.env`:

```bash
UPTIMEROBOT_API_KEY=
PAGESPEED_API_KEY=
VIRUSTOTAL_API_KEY=
URLSCAN_API_KEY=
SUCURI_ENABLED=true
SSLLABS_ENABLED=true
ZAP_ENABLED=false
ZAP_API_URL=http://localhost:8080
ZAP_API_KEY=
ZAP_AUTHORIZED=false
```

Provider calls use rate limiting and transient retries. Permanent failures
(401/403/404) are not retried.

### Provider decisions

The final service stack deliberately avoids overlapping paid integrations:

- **Kept:** UptimeRobot, Google PageSpeed Insights, VirusTotal, Qualys SSL Labs.
- **Optional:** urlscan.io (deeper browser inspection), Sucuri SiteCheck
  (specialized malware monitoring), OWASP ZAP (authorized vulnerability scans).
- **Removed:** GTmetrix (overlaps PageSpeed), Google Web Risk (overlaps
  VirusTotal), SecurityTrails (native DNS covers the requirement), and
  Wappalyzer (native fingerprinting covers the requirement).

### SSRF protection

Target URLs are user-controlled, so native checks use `core/security.py`:

- Private, loopback, link-local, carrier-grade NAT, IPv6 ULA, and cloud
  metadata ranges are blocked.
- Every redirect hop is validated before following it.
- DNS is resolved and private destinations are rejected before connecting
  (DNS-rebinding defence).
- Response bodies are streamed and capped (2 MB pages, 4 KB sensitive-path
  probes). Exposed files are detected by signature only and are never stored
  or returned.

### Vulnerability scanning safety

OWASP ZAP is disabled by default. Even when `ZAP_ENABLED=true`, active
scanning requires `ZAP_AUTHORIZED=true`; otherwise the category remains
`not_assessed` with an explicit authorization warning. Only scan systems you
own or have written permission to test.

### Database tables

Two tables are added alongside the existing monitoring tables:

- `assessment_runs` — one snapshot per site per run (overall score/status,
  category scores, threat status, serialized categories, finding count).
- `assessment_findings` — individual findings with severity, component,
  evidence, remediation, and provider.

If PostgreSQL cannot be reached at startup, the application falls back to
`data/monitor.db` (SQLite) so local runs and tests still work.

## Local setup

```bash
cd site_monitor
python -m venv venv && source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env   # then fill in real SMTP credentials
export $(cat .env | xargs)   # or use python-dotenv / your shell's env loading
python run_daily.py
```

Gmail note: you can't use your normal password over SMTP. Turn on
2-Step Verification on the sending account, then create an **App
Password** (Google Account → Security → App passwords) and use that
as `SMTP_PASSWORD`.

## About your "Render will sleep" worry — use Cron Jobs, not a Worker

You're right to worry about this, but the fix is to pick the right
Render service type instead of fighting the sleep behavior:

- A free **Web Service** spins down after ~15 minutes with no
  incoming HTTP traffic — bad fit, since nothing is "visiting" this
  app.
- An always-on **Background Worker** (running `scheduler.py` in a
  loop) does *not* sleep, but Render only offers that on a **paid**
  plan.
- **Render Cron Jobs** are free, built for exactly this ("run this
  script on a schedule"), spin up only to execute, then shut down —
  no idle billing, no sleep problem, because there's nothing meant to
  stay running between runs.

**Recommendation: deploy `run_daily.py` as a Render Cron Job.**

### Render Cron Job setup

1. Push this project to a GitHub repo.
2. In Render: **New → Cron Job**.
3. Build command: `pip install -r requirements.txt`
4. Command: `python run_daily.py`
5. Schedule: pick a time near the end of the working day, e.g.
   `0 20 * * *` (20:00 UTC daily — adjust for your timezone).
6. Add the environment variables from `.env.example` under the
   service's **Environment** tab (real SMTP credentials, `EMAIL_TO`,
   etc).
7. **Storage**: a Cron Job's filesystem is wiped between runs, so
   SQLite (the default) would lose history every time and the
   "weekly" report would only ever see one day of data. Instead:
   - Add a free **Render Postgres** instance (Render → New →
     PostgreSQL), copy its **Internal Database URL**, and set it as
     the `DATABASE_URL` environment variable on the Cron Job. The
     code already supports Postgres — no changes needed.

That's it — `run_daily.py` checks every site, saves the results to
Postgres, and emails the daily report every time it runs; on the
weekday set by `WEEKLY_REPORT_DAY` (default Sunday) it also emails
the weekly summary pulled from the last 7 days of stored results.

If you'd rather run the weekly summary as its own separate cron
schedule (e.g. Sunday night specifically) instead of piggybacking on
`run_daily.py`, add a **second** Cron Job pointed at `run_weekly.py`
with its own schedule, e.g. `0 21 * * 0`.

### Alternative: always-on worker

If you do have (or later upgrade to) a paid plan and prefer a single
long-running process instead of Cron Jobs, deploy `scheduler.py` as a
**Background Worker** instead — it schedules the daily run internally
via the `schedule` library and needs no external cron trigger. Same
Postgres recommendation applies if the disk isn't persistent.

## A note on false "down" positives

Some hosts sit behind a firewall/CDN (e.g. Cloudflare) that blocks
requests from cloud/datacenter IPs regardless of headers, and will
return `HTTP 403` even though the site is genuinely up for real
visitors. If a site consistently shows `HTTP 403` in the report while
being reachable in a normal browser, that's very likely why — not an
actual outage. Options: ask that host's provider to allow-list
Render's outbound IP, or treat repeated 403s (as opposed to timeouts/
connection errors) as "possibly blocked, verify manually" rather than
"down" in your own review of the report.

## Tuning

All of the following are environment variables (see `.env.example`):

- `SLOW_RESPONSE_THRESHOLD` — seconds before a response is flagged "slow"
- `EXPIRY_WARNING_DAYS` — how many days out an expiry gets flagged/highlighted
- `WEEKLY_REPORT_DAY` — 0=Monday … 6=Sunday, when the weekly summary goes out
- `HTTP_TIMEOUT` — request timeout in seconds

To add or remove monitored sites, edit the `SITES` list in `config.py`.

cd /home/peterpaul/Documents/site_monitor
./venv/bin/python run_daily.py