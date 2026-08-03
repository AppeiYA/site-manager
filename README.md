# Website Monitor

Monitors a list of websites daily for:
1. **Uptime / activity** — is it responding, and how fast (HTTP check)
2. **Domain expiry** — WHOIS lookup on the registration
3. **SSL expiry** — TLS certificate `notAfter` date

It stores every check in a database, emails a **daily report**
(today's issues + anything expiring within `EXPIRY_WARNING_DAYS`,
highlighted in red) to `traceworka@gmail.com`, and emails a **weekly
summary** of all sites once a week.

## Files

| File           | Purpose                                              |
|----------------|-------------------------------------------------------|
| `config.py`    | Site list + all tunable settings                      |
| `checks.py`    | HTTP / SSL / WHOIS check functions                     |
| `db.py`        | SQLAlchemy models + storage (SQLite or Postgres)       |
| `report.py`    | Builds the daily/weekly HTML email bodies              |
| `mailer.py`    | Sends the email via SMTP                               |
| `run_daily.py` | **Main entry point** — checks + daily email (+ weekly email on the configured day) |
| `run_weekly.py`| Optional standalone weekly-only entry point            |
| `scheduler.py` | Alternative: an always-on process that self-schedules  |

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