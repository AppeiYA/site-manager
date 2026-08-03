"""
run_weekly.py
-------------
Optional standalone entry point that only sends the weekly summary,
using whatever check results are already in the database.

Use this instead of relying on run_daily.py's built-in weekly trigger
if you'd rather configure the weekly cadence as its own Render Cron
Job (e.g. schedule: "0 21 * * 0" for every Sunday at 21:00 UTC).

    python run_weekly.py
"""

import db
from reviewer import review_and_send


def main():
    week_rows = db.get_week_results()
    review_and_send(week_rows, report_type="Weekly")


if __name__ == "__main__":
    main()

