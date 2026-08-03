"""
app.py
------
FastAPI Web GUI and Application Server for Site Monitor.
Provides a modern dashboard UI, live status APIs, report generation/emailing,
and background automated scheduling for Render deployment.
"""

import os
import sys
import logging
from datetime import datetime, timezone
from typing import Optional, List

from fastapi import FastAPI, Request, HTTPException, BackgroundTasks, Body
from fastapi.responses import HTMLResponse, FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel
from apscheduler.schedulers.background import BackgroundScheduler

import config
import db
import mailer
import report
from checks import run_all_checks
from pdf_report import generate_pdf_report

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("site_monitor_gui")

app = FastAPI(title="Site Monitor Dashboard", version="2.0")

# Setup directories
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
TEMPLATES_DIR = os.path.join(BASE_DIR, "templates")
STATIC_DIR = os.path.join(BASE_DIR, "static")
REPORTS_DIR = os.path.join(BASE_DIR, "reports")

os.makedirs(TEMPLATES_DIR, exist_ok=True)
os.makedirs(STATIC_DIR, exist_ok=True)
os.makedirs(REPORTS_DIR, exist_ok=True)

app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
templates = Jinja2Templates(directory=TEMPLATES_DIR)

# Global runtime state for overrides & latest check cache
runtime_state = {
    "is_checking": False,
    "last_check_time": None,
    "current_results": [],
    "overrides": {}  # site_url -> override_dict
}

# --- APScheduler setup for automatic daily runs on Render -------------------
scheduler = BackgroundScheduler(timezone="UTC")

def scheduled_daily_run():
    logger.info("Executing scheduled daily check run...")
    try:
        results = run_all_checks()
        db.save_results(results)
        
        # Format results with overrides
        formatted = format_results(results)
        runtime_state["current_results"] = formatted
        runtime_state["last_check_time"] = datetime.now(timezone.utc).isoformat()
        
        # Generate PDF report
        now = datetime.now(timezone.utc)
        pdf_path = os.path.join(REPORTS_DIR, f"daily_report_{now.strftime('%Y-%m-%d')}.pdf")
        generate_pdf_report(formatted, output_filename=pdf_path, report_type="Daily", report_date=now)
        
        # Auto-send email if enabled in config/env
        if os.getenv("AUTO_SEND_EMAIL", "1").lower() in ("1", "true", "yes"):
            html_body = report.build_daily_report_html(formatted)
            subject = f"Daily Website Monitoring Report — {now.strftime('%d %b %Y')}"
            mailer.send_email(subject=subject, html_body=html_body, to=config.EMAIL_TO, attachment_path=pdf_path)
            db.save_report_history("Daily", config.EMAIL_TO, pdf_path, "SENT")
            logger.info("Scheduled daily email sent successfully!")
    except Exception as e:
        logger.error(f"Error in scheduled daily run: {e}", exc_info=True)

# Schedule run every day at 20:00 UTC (or configured hour)
run_hour = int(os.getenv("DAILY_RUN_HOUR_UTC", "20"))
scheduler.add_job(scheduled_daily_run, 'cron', hour=run_hour, minute=0, id='daily_check_job')

@app.on_event("startup")
def startup_event():
    scheduler.start()
    logger.info(f"APScheduler started. Daily check scheduled for {run_hour}:00 UTC.")
    # Load latest DB results if available
    load_latest_results_from_db()

@app.on_event("shutdown")
def shutdown_event():
    scheduler.shutdown()

def load_latest_results_from_db():
    try:
        db_rows = db.get_today_results()
        if not db_rows:
            # fetch last available results
            db_rows = db.get_week_results()
        if db_rows:
            # deduplicate by url (keep most recent)
            seen_urls = set()
            latest = []
            for r in reversed(db_rows):
                url = getattr(r, "url", "")
                if url not in seen_urls:
                    seen_urls.add(url)
                    latest.append(r)
            latest.reverse()
            runtime_state["current_results"] = format_results(latest)
            runtime_state["last_check_time"] = datetime.now(timezone.utc).isoformat()
    except Exception as e:
        logger.warning(f"Could not load initial DB results: {e}")

def format_results(raw_results):
    formatted = []
    for r in raw_results:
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
        
        # Apply runtime override if present
        url = item.get("url")
        if url in runtime_state["overrides"]:
            ov = runtime_state["overrides"][url]
            item["override_threat"] = ov.get("override_threat")
            if ov.get("is_up") is not None:
                item["is_up"] = ov.get("is_up")
            if ov.get("is_bot_defender") is not None:
                item["is_bot_defender"] = ov.get("is_bot_defender")
        else:
            item.setdefault("override_threat", None)
            item.setdefault("is_bot_defender", False)
            err = item.get("error_message") or ""
            if "403" in err or "Cloudflare" in err or "Bot" in err:
                item["is_bot_defender"] = True
                
        # Format dates for JSON
        if isinstance(item.get("ssl_expiry"), datetime):
            item["ssl_expiry"] = item["ssl_expiry"].strftime("%Y-%m-%d")
        if isinstance(item.get("domain_expiry"), datetime):
            item["domain_expiry"] = item["domain_expiry"].strftime("%Y-%m-%d")
            
        formatted.append(item)
    return formatted

# --- API Models --------------------------------------------------------------
class OverrideRequest(BaseModel):
    url: str
    override_threat: Optional[str] = None
    is_up: Optional[bool] = None
    is_bot_defender: Optional[bool] = None

class SendEmailRequest(BaseModel):
    report_type: str = "Daily"  # Daily or Weekly
    recipient: Optional[str] = None

# --- Routes ------------------------------------------------------------------

@app.get("/", response_class=HTMLResponse)
def get_dashboard(request: Request):
    return templates.TemplateResponse(request, "index.html", {
        "email_to": config.EMAIL_TO,
        "smtp_user": config.SMTP_USERNAME
    })


@app.get("/api/status")
def get_status():
    jobs = scheduler.get_jobs()
    next_run = None
    if jobs:
        nr = getattr(jobs[0], "next_run_time", None)
        if nr:
            next_run = nr.isoformat()

    
    results = runtime_state["current_results"]
    total = len(results)
    up_count = sum(1 for r in results if r.get("is_up") and not r.get("override_threat"))
    overridden_count = sum(1 for r in results if r.get("override_threat"))
    down_count = sum(1 for r in results if not r.get("is_up") and not r.get("override_threat"))
    bot_defender_count = sum(1 for r in results if r.get("is_bot_defender"))

    return {
        "is_checking": runtime_state["is_checking"],
        "last_check_time": runtime_state["last_check_time"],
        "next_scheduled_run": next_run,
        "recipient_email": config.EMAIL_TO,
        "sender_email": config.SMTP_USERNAME,
        "summary": {
            "total": total,
            "up": up_count,
            "overridden": overridden_count,
            "down": down_count,
            "bot_defender": bot_defender_count
        },
        "results": results
    }


def run_check_worker():
    runtime_state["is_checking"] = True
    try:
        raw_results = run_all_checks()
        db.save_results(raw_results)
        runtime_state["current_results"] = format_results(raw_results)
        runtime_state["last_check_time"] = datetime.now(timezone.utc).isoformat()
        
        # Regenerate latest daily PDF
        now = datetime.now(timezone.utc)
        pdf_path = os.path.join(REPORTS_DIR, f"daily_report_{now.strftime('%Y-%m-%d')}.pdf")
        generate_pdf_report(runtime_state["current_results"], output_filename=pdf_path, report_type="Daily", report_date=now)
    except Exception as e:
        logger.error(f"Error during manual check run: {e}")
    finally:
        runtime_state["is_checking"] = False

@app.post("/api/run-check")
def trigger_manual_check(background_tasks: BackgroundTasks):
    if runtime_state["is_checking"]:
        return {"status": "busy", "message": "A check run is already in progress."}
    
    background_tasks.add_task(run_check_worker)
    return {"status": "started", "message": "Website check triggered successfully."}

@app.post("/api/override")
def apply_override(req: OverrideRequest):
    runtime_state["overrides"][req.url] = {
        "override_threat": req.override_threat,
        "is_up": req.is_up,
        "is_bot_defender": req.is_bot_defender
    }
    # update in current results if present
    for r in runtime_state["current_results"]:
        if r.get("url") == req.url:
            if req.override_threat is not None:
                r["override_threat"] = req.override_threat
            if req.is_up is not None:
                r["is_up"] = req.is_up
            if req.is_bot_defender is not None:
                r["is_bot_defender"] = req.is_bot_defender
                
    # Regenerate latest daily PDF with override applied
    now = datetime.now(timezone.utc)
    pdf_path = os.path.join(REPORTS_DIR, f"daily_report_{now.strftime('%Y-%m-%d')}.pdf")
    generate_pdf_report(runtime_state["current_results"], output_filename=pdf_path, report_type="Daily", report_date=now)
    
    return {"status": "success", "message": f"Override applied for {req.url}"}

@app.get("/api/pdf/latest")
def get_latest_pdf(report_type: str = "Daily"):
    now = datetime.now(timezone.utc)
    date_str = now.strftime("%Y-%m-%d")
    pdf_path = os.path.join(REPORTS_DIR, f"{report_type.lower()}_report_{date_str}.pdf")
    
    if not os.path.exists(pdf_path):
        # Generate on demand
        results = runtime_state["current_results"]
        if not results:
            db_rows = db.get_today_results() or db.get_week_results()
            results = format_results(db_rows)
        generate_pdf_report(results, output_filename=pdf_path, report_type=report_type, report_date=now)
        
    return FileResponse(pdf_path, media_type="application/pdf", filename=os.path.basename(pdf_path))

@app.post("/api/send-email")
def send_email_report(req: SendEmailRequest):
    now = datetime.now(timezone.utc)
    report_type = req.report_type.capitalize()
    recipient = req.recipient or config.EMAIL_TO
    
    pdf_path = os.path.join(REPORTS_DIR, f"{report_type.lower()}_report_{now.strftime('%Y-%m-%d')}.pdf")
    
    if report_type == "Weekly":
        rows = db.get_week_results()
        formatted_rows = format_results(rows) if rows else runtime_state["current_results"]
        generate_pdf_report(formatted_rows, output_filename=pdf_path, report_type="Weekly", report_date=now)
        html_body = report.build_weekly_report_html(formatted_rows)
        subject = f"Weekly Website Monitoring Summary Report — {now.strftime('%d %b %Y')}"
    else:
        formatted_rows = runtime_state["current_results"]
        if not os.path.exists(pdf_path):
            generate_pdf_report(formatted_rows, output_filename=pdf_path, report_type="Daily", report_date=now)
        html_body = report.build_daily_report_html(formatted_rows)
        subject = f"Daily Website Monitoring Report — {now.strftime('%d %b %Y')}"
        
    try:
        mailer.send_email(subject=subject, html_body=html_body, to=recipient, attachment_path=pdf_path)
        db.save_report_history(report_type, recipient, pdf_path, "SENT")
        return {"status": "success", "message": f"{report_type} report email successfully sent to {recipient}!"}
    except Exception as e:
        logger.error(f"Failed to send email: {e}", exc_info=True)
        db.save_report_history(report_type, recipient, pdf_path, "FAILED")
        return JSONResponse(
            status_code=500,
            content={"status": "error", "message": f"Failed to send email: {str(e)}"}
        )


@app.get("/api/reports/history")
def get_report_history():
    try:
        history = db.get_recent_reports(limit=20)
        return {"history": history}
    except Exception as e:
        return {"history": [], "error": str(e)}

if __name__ == "__main__":
    import uvicorn
    port = int(os.getenv("PORT", "8000"))
    uvicorn.run("app:app", host="0.0.0.0", port=port, reload=True)
