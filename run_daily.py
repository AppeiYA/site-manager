"""
run_daily.py
------------
Entry point for a daily run:
  1. Run the shared combined monitoring job (checks first, then assessments
     with overlap protection and rate-limit pacing)
  2. Email the daily report
  3. If today is the configured weekly-report day, also email the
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
import runner
from reviewer import review_and_send


def main():
    print(f"[{datetime.now(timezone.utc).isoformat()}] Starting daily combined run...")

    try:
        outcome = runner.run_combined_monitor_job(
            triggered_by="run_daily",
            run_assessments_async=False,
        )
        if outcome.get("status") == "busy":
            print("A monitoring run is already in progress; skipping.")
            return
        print(
            f"Checked {len(outcome.get('results', []))} sites and "
            f"assessed {len(outcome.get('assessments', []))} sites."
        )
    except Exception:
        print("FATAL: combined run failed:", file=sys.stderr)
        traceback.print_exc()
        raise

    # --- Daily report review & send ---------------------------------------
    today_rows = db.get_today_results()
    review_and_send(today_rows, report_type="Daily")

    # --- Weekly report (only on the configured day) ------------------------
    if datetime.now(timezone.utc).weekday() == config.WEEKLY_REPORT_DAY:
        week_rows = db.get_week_results()
        review_and_send(week_rows, report_type="Weekly")


if __name__ == "__main__":
    main()
