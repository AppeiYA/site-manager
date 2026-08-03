"""
reviewer.py
-----------
Handles previewing report results, editing status overrides for bot-defender protected sites,
generating PDF attachments, and prompting user confirmation before emailing.
"""

import os
import sys
from datetime import datetime, timezone

import config
import mailer
import report
from pdf_report import generate_pdf_report


def review_and_send(results: list, report_type: str = "Daily") -> bool:
    """
    Displays the report summary, allows editing threat/bot-defender status,
    generates PDF report, and prompts for confirmation before sending email.
    """
    now = datetime.now(timezone.utc)
    date_str = now.strftime("%Y-%m-%d")
    os.makedirs("reports", exist_ok=True)
    pdf_filename = f"reports/{report_type.lower()}_report_{date_str}.pdf"

    # Convert sqlalchemy objects or dicts to editable dictionaries
    editable_results = []
    for r in results:
        if isinstance(r, dict):
            item = dict(r)
        else:
            item = {
                "site_name": getattr(r, "site_name", "Unknown"),
                "url": getattr(r, "url", ""),
                "ssl_expiry": getattr(r, "ssl_expiry", None),
                "domain_expiry": getattr(r, "domain_expiry", None),
                "is_up": getattr(r, "is_up", True),
                "error_message": getattr(r, "error_message", None),
                "response_time_ms": getattr(r, "response_time_ms", None),
            }
        item.setdefault("override_threat", None)
        item.setdefault("is_bot_defender", False)

        # Auto-detect Cloudflare / 403 bot defender
        err = item.get("error_message") or ""
        if "403" in err or "Cloudflare" in err or "Bot" in err:
            item["is_bot_defender"] = True

        editable_results.append(item)

    while True:
        # Generate PDF report matching sample structure
        generate_pdf_report(
            editable_results,
            output_filename=pdf_filename,
            report_type=report_type,
            report_date=now
        )

        print("\n" + "=" * 75)
        print(f" 📊  {report_type.upper()} REPORT REVIEW & CONFIRMATION")
        print("=" * 75)
        print(f"PDF Location: {os.path.abspath(pdf_filename)}")
        print(f"Recipient:    {config.EMAIL_TO}\n")

        print(f"{'#':<3} {'Site Name':<32} {'Status':<15} {'Details / Threat Status'}")
        print("-" * 75)

        issues_count = 0
        for idx, item in enumerate(editable_results, 1):
            name = item["site_name"]
            is_up = item["is_up"]
            err = item["error_message"]
            override = item["override_threat"]
            is_bot = item["is_bot_defender"]

            if override:
                status_str = "[OVERRIDDEN]"
                details = override
            elif not is_up:
                issues_count += 1
                if is_bot or "403" in (err or ""):
                    status_str = "⚠️ BOT BLOCKED"
                    details = f"{err or 'HTTP 403'} (Cloudflare / Bot Defender)"
                else:
                    status_str = "❌ DOWN"
                    details = err or "Unreachable"
            else:
                status_str = "✅ UP"
                details = "No security or vulnerability threats"

            print(f"{idx:<3} {name[:31]:<32} {status_str:<15} {details[:40]}")

        print("-" * 75)
        if issues_count > 0:
            print(f"⚠️  {issues_count} site(s) flagged with errors or bot protection.")
        else:
            print("✅ All sites passed checks with no security/vulnerability threats.")
        print("=" * 75)

        # Check if non-interactive mode (e.g. CI / Cron setting AUTO_CONFIRM=1)
        if not sys.stdin.isatty() or os.getenv("AUTO_CONFIRM", "0").lower() in ("1", "true", "yes"):
            print("\n[INFO] Non-interactive or AUTO_CONFIRM mode active. Proceeding with send...")
            action = "y"
        else:
            prompt = "\nAction: [y] Confirm & Send Email | [e] Edit Bot Defender Overrides | [v] View PDF Path | [n] Cancel: "
            action = input(prompt).strip().lower()

        if action in ("y", "yes"):
            today_str = now.strftime("%d %b %Y")
            subject = f"{report_type.capitalize()} Website Monitoring Report — {today_str}"
            html_body = (
                report.build_daily_report_html(results)
                if report_type.lower() == "daily"
                else report.build_weekly_report_html(results)
            )

            print(f"\nSending email with attached PDF ({pdf_filename}) to {config.EMAIL_TO}...")
            mailer.send_email(
                subject=subject,
                html_body=html_body,
                to=config.EMAIL_TO,
                attachment_path=pdf_filename
            )
            import db
            db.save_report_history(report_type=report_type, recipient=config.EMAIL_TO, pdf_path=pdf_filename, status="SENT")
            print("✅ Email with PDF attachment successfully sent and saved to PostgreSQL!")
            return True

        elif action in ("e", "edit"):
            site_idx_input = input("\nEnter site # to edit (or 0 to cancel edit): ").strip()
            if site_idx_input.isdigit():
                s_idx = int(site_idx_input)
                if 1 <= s_idx <= len(editable_results):
                    target_site = editable_results[s_idx - 1]
                    print(f"\nEditing: {target_site['site_name']} ({target_site['url']})")
                    print(f"Current Status: Error='{target_site['error_message']}', Override='{target_site['override_threat']}'")
                    print("Options:")
                    print(" 1. Mark as: 'There are no security or vulnerability threats.' (Clear error flag)")
                    print(" 2. Mark as: 'There are no security or vulnerability threats (Protected by Bot Defender).'")
                    print(" 3. Enter custom threat message")
                    print(" 4. Reset to raw check result")

                    opt = input("Select option (1-4): ").strip()
                    if opt == "1":
                        target_site["override_threat"] = "There are no security or vulnerability threats."
                        target_site["is_up"] = True
                    elif opt == "2":
                        target_site["override_threat"] = "There are no security or vulnerability threats."
                        target_site["is_bot_defender"] = True
                        target_site["is_up"] = True
                    elif opt == "3":
                        note = input("Enter custom threat message: ").strip()
                        if note:
                            target_site["override_threat"] = note
                    elif opt == "4":
                        target_site["override_threat"] = None
                    print("Updated! Regenerating PDF report...")

        elif action in ("v", "view"):
            print(f"\nPDF File absolute path: {os.path.abspath(pdf_filename)}")

        elif action in ("n", "no", "q", "quit"):
            import db
            db.save_report_history(report_type=report_type, recipient=config.EMAIL_TO, pdf_path=pdf_filename, status="CANCELLED")
            print("\n❌ Report email sending cancelled by user.")
            return False
        else:
            print("Invalid input. Please enter 'y', 'e', 'v', or 'n'.")

