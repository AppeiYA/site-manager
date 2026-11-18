"""
run_daily.py
------------
Entry point for a daily run:
  1. Check every site (HTTP, SSL, WHOIS domain expiry)
  2. Store the results
  3. Run comprehensive health, performance, DNS, TLS, threat, and
     security assessments
  4. Email the daily report
  5. If today is the configured weekly-report day, also email the
     weekly summary (see config.WEEKLY_REPORT_DAY)

This is the script Render's Cron Job (or the standalone scheduler)
should invoke once per day, ideally at the end of the working day.

    python run_daily.py
"""

import sys
import traceback
from datetime import datetime, timezone

import config
import db
from checks import run_all_checks
from reviewer import review_and_send


def main():
    print(f"[{datetime.now(timezone.utc).isoformat()}] Starting daily check run...")

    try:
        results = run_all_checks()
        db.save_results(results)
        print(f"Checked {len(results)} sites.")
    except Exception:
        print("FATAL: check run failed:", file=sys.stderr)
        traceback.print_exc()
        raise

    # --- Comprehensive Security & Health Assessments ----------------------
    try:
        print(f"[{datetime.now(timezone.utc).isoformat()}] Starting comprehensive health and security assessments...")
        from checks import run_all_assessments
        assessments = run_all_assessments()
        print(f"Completed comprehensive assessments for {len(assessments)} sites.")
    except Exception as exc:
        print(f"Non-fatal assessment run exception: {exc}", file=sys.stderr)
        traceback.print_exc()

    # --- Daily report review & send ---------------------------------------
    today_rows = db.get_today_results()
    review_and_send(today_rows, report_type="Daily")

    # --- Weekly report (only on the configured day) ------------------------
    if datetime.now(timezone.utc).weekday() == config.WEEKLY_REPORT_DAY:
        week_rows = db.get_week_results()
        review_and_send(week_rows, report_type="Weekly")


if __name__ == "__main__":
    main()

