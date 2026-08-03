"""
scheduler.py
------------
Alternative to Render Cron Jobs: a single long-running process that
schedules the daily check/report internally using the `schedule`
library, and just sleeps between runs.

Only use this if you deploy as a Render "Background Worker" (paid —
free tier does not offer always-on background workers, and a free
"Web Service" will spin down after inactivity, which would kill this
loop). For a free-tier-friendly setup, use Render Cron Jobs and
run_daily.py / run_weekly.py directly instead — see README.md.

    python scheduler.py
"""

import time
from datetime import datetime, timezone

import schedule

import config
from run_daily import main as run_daily_main

# Time of day (24h, UTC) the daily check + report should run.
DAILY_RUN_TIME_UTC = "20:00"


def job():
    print(f"[{datetime.now(timezone.utc).isoformat()}] Running scheduled job...")
    try:
        run_daily_main()
    except Exception as exc:
        print(f"Scheduled job failed: {exc}")


def main():
    schedule.every().day.at(DAILY_RUN_TIME_UTC).do(job)
    print(f"Scheduler started. Daily run scheduled for {DAILY_RUN_TIME_UTC} UTC. "
          f"Weekly report piggybacks on the daily run on weekday={config.WEEKLY_REPORT_DAY} (0=Mon).")
    while True:
        schedule.run_pending()
        time.sleep(30)


if __name__ == "__main__":
    main()
