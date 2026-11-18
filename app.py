"""
app.py
------
FastAPI Web GUI and Application Server for Site Monitor.
Provides a modern dashboard UI, live status APIs, report generation/emailing,
and background automated scheduling for Render deployment.
"""

import os
import sys

import time
import hmac
import hashlib
import secrets
import json
import logging
import urllib.parse
from datetime import datetime, timezone
from typing import Optional, List

import requests
from fastapi import FastAPI, Request, HTTPException, BackgroundTasks, Body
from fastapi.responses import HTMLResponse, FileResponse, JSONResponse, RedirectResponse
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

# --- Security & Session Utilities -------------------------------------------
def create_session_token() -> str:
    """Generate an HMAC-SHA256 signed session token containing timestamp and salt."""
    timestamp = str(int(time.time()))
    salt = secrets.token_hex(16)
    payload = f"{timestamp}:{salt}"
    sig = hmac.new(config.SECRET_KEY.encode(), payload.encode(), hashlib.sha256).hexdigest()
    return f"{payload}.{sig}"


def verify_session_token(token: str) -> bool:
    """Verify validity and expiration of a session token."""
    if not token or not isinstance(token, str) or "." not in token:
        return False
    try:
        payload, sig = token.rsplit(".", 1)
        expected_sig = hmac.new(config.SECRET_KEY.encode(), payload.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected_sig):
            return False
        timestamp_str = payload.split(":", 1)[0]
        ts = int(timestamp_str)
        max_age = config.SESSION_MAX_AGE_DAYS * 86400
        if time.time() - ts > max_age:
            return False
        return True
    except Exception:
        return False


def verify_access_pin(pin: str) -> bool:
    """Timing-attack-safe comparison against the configured ACCESS_PIN."""
    if not pin or not isinstance(pin, str):
        return False
    return hmac.compare_digest(pin.strip(), config.ACCESS_PIN)


def is_request_authenticated(request: Request) -> bool:
    """Check if request carries a valid session cookie, X-Access-Pin header, or Bearer PIN."""
    # 1. Session Cookie
    cookie_token = request.cookies.get(config.SESSION_COOKIE_NAME)
    if cookie_token and verify_session_token(cookie_token):
        return True

    # 2. X-Access-Pin header (useful for automation, curl, test client)
    pin_header = request.headers.get("X-Access-Pin")
    if pin_header and verify_access_pin(pin_header):
        return True

    # 3. Authorization: Bearer <pin/token>
    auth_header = request.headers.get("Authorization")
    if auth_header and auth_header.startswith("Bearer "):
        token = auth_header[7:].strip()
        if verify_access_pin(token) or verify_session_token(token):
            return True

    return False


PUBLIC_EXACT_PATHS = {"/login", "/logout"}
PUBLIC_PREFIXES = ("/static/", "/favicon.ico")


@app.middleware("http")
async def auth_gatekeeper(request: Request, call_next):
    """Enforce strict authentication across all protected pages and API endpoints."""
    path = request.url.path

    # Public static files and auth pages
    if path in PUBLIC_EXACT_PATHS or any(path.startswith(prefix) for prefix in PUBLIC_PREFIXES):
        return await call_next(request)

    # Google OAuth callback
    if path == "/oauth2callback":
        return await call_next(request)

    # Enforce authentication
    if not is_request_authenticated(request):
        # APIs, PDF reports, and OAuth start return 401 Unauthorized JSON
        if path.startswith("/api/") or path.startswith("/auth/"):
            return JSONResponse(
                status_code=401,
                content={
                    "status": "error",
                    "message": "Unauthorized: Valid Access PIN required."
                }
            )
        # Dashboard or web navigation redirects to login
        return RedirectResponse(url="/login", status_code=303)

    return await call_next(request)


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
        if "id" not in item or not item["id"]:
            try:
                all_sites = db.get_all_sites()
                for s in all_sites:
                    if s["url"] == url:
                        item["id"] = s["id"]
                        break
            except Exception:
                pass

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
class AddSiteRequest(BaseModel):
    name: str
    url: str
    domain: Optional[str] = None

class OverrideRequest(BaseModel):
    url: str
    override_threat: Optional[str] = None
    is_up: Optional[bool] = None
    is_bot_defender: Optional[bool] = None

class SendEmailRequest(BaseModel):
    report_type: str = "Daily"  # Daily or Weekly
    recipient: Optional[str] = None


# --- Routes ------------------------------------------------------------------

@app.get("/login", response_class=HTMLResponse)
def get_login_page(request: Request):
    """Render the login screen, or redirect to dashboard if already authenticated."""
    if is_request_authenticated(request):
        return RedirectResponse(url="/", status_code=303)
    return templates.TemplateResponse(request, "login.html", {"error": None})


@app.post("/login")
async def handle_login(request: Request):
    """Validate Access PIN and issue secure session cookie."""
    pin = None
    content_type = request.headers.get("content-type", "")
    is_json = "application/json" in content_type

    try:
        raw_body = await request.body()
        if is_json:
            data = json.loads(raw_body.decode("utf-8") or "{}")
            pin = data.get("pin")
        else:
            data = urllib.parse.parse_qs(raw_body.decode("utf-8") or "")
            pin = data.get("pin", [None])[0]
    except Exception as exc:
        logger.warning(f"Error parsing login request body: {exc}")
        pin = None

    if not verify_access_pin(pin or ""):
        if is_json:
            return JSONResponse(
                status_code=401,
                content={"status": "error", "message": "Invalid Access PIN. Please try again."}
            )
        return templates.TemplateResponse(request, "login.html", {
            "error": "Invalid Access PIN. Please try again."
        }, status_code=401)

    token = create_session_token()
    max_age = config.SESSION_MAX_AGE_DAYS * 86400

    if is_json:
        response = JSONResponse(content={"status": "success", "message": "Authenticated successfully."})
    else:
        response = RedirectResponse(url="/", status_code=303)

    response.set_cookie(
        key=config.SESSION_COOKIE_NAME,
        value=token,
        max_age=max_age,
        httponly=True,
        samesite="lax",
        secure=request.url.scheme == "https",
        path="/"
    )
    return response


@app.get("/logout")
@app.post("/logout")
def handle_logout():
    """Clear session cookie and redirect to login screen."""
    response = RedirectResponse(url="/login", status_code=303)
    response.delete_cookie(config.SESSION_COOKIE_NAME, path="/")
    return response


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

@app.post("/api/sites")
def add_new_site(req: AddSiteRequest, background_tasks: BackgroundTasks):
    """Add a new website to the monitoring list and immediately trigger a background check."""
    try:
        new_site = db.add_site(name=req.name, url=req.url, domain=req.domain)
        # Trigger background check run so the new site immediately appears with status in dashboard
        if not runtime_state["is_checking"]:
            background_tasks.add_task(run_check_worker)
        return {"status": "success", "message": f"Successfully registered '{new_site['name']}'!", "site": new_site}
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    except Exception as e:
        logger.error(f"Error adding new site: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to add site: {str(e)}")


@app.get("/api/sites")
def list_sites():
    """Retrieve all monitored websites."""
    return {"sites": db.get_all_sites()}


@app.delete("/api/sites/{site_id}")
def remove_site(site_id: int):
    """Remove a website from monitoring."""
    success = db.delete_site(site_id)
    if not success:
        raise HTTPException(status_code=404, detail="Site not found.")
    return {"status": "success", "message": "Site removed from monitoring list."}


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


# --- Comprehensive Website Health & Security Assessment APIs ---------------

@app.get("/api/assessments")
def get_assessments():
    """Retrieve the latest health, performance, and security assessments for all sites."""
    try:
        assessments = db.get_latest_assessments()
        return {"assessments": assessments, "total": len(assessments)}
    except Exception as exc:
        logger.error(f"Failed to fetch assessments: {exc}")
        return JSONResponse(status_code=500, content={"error": str(exc)})


@app.get("/api/assessments/{site_name}")
def get_site_assessment(site_name: str):
    """Retrieve detailed assessment results, scores, and findings for a specific site."""
    try:
        assessment = db.get_latest_assessment_for_site(site_name)
        if not assessment:
            raise HTTPException(status_code=404, detail=f"No assessment found for site '{site_name}'.")
        return {"assessment": assessment}
    except HTTPException:
        raise
    except Exception as exc:
        logger.error(f"Failed to fetch assessment for {site_name}: {exc}")
        return JSONResponse(status_code=500, content={"error": str(exc)})


@app.get("/api/assessments/{site_name}/history")
def get_site_assessment_history(site_name: str, limit: int = 30):
    """Retrieve historical assessment scores for trend analysis."""
    try:
        history = db.get_assessment_history(site_name, limit=limit)
        if not history:
            raise HTTPException(status_code=404, detail=f"No assessment history found for site '{site_name}'.")
        return {"site_name": site_name, "history": history, "total": len(history)}
    except HTTPException:
        raise
    except Exception as exc:
        logger.error(f"Failed to fetch assessment history for {site_name}: {exc}")
        return JSONResponse(status_code=500, content={"error": str(exc)})


@app.post("/api/assessments/run")
def trigger_assessments(background_tasks: BackgroundTasks, site_name: Optional[str] = None):
    """Trigger on-demand health, performance, and security assessments."""
    from checks import run_all_assessments, assess_single_site

    if site_name:
        all_sites = db.get_all_sites()
        target = next(
            (s for s in all_sites if s["name"].lower() == site_name.lower()),
            None,
        )
        if not target:
            raise HTTPException(status_code=404, detail=f"No monitored site found named '{site_name}'.")

        def _run_single():
            try:
                assess_single_site(target)
            except Exception as exc:
                logger.error(f"Background assessment run error for {site_name}: {exc}")

        background_tasks.add_task(_run_single)
        message = f"Assessment run initiated for {target['name']}."
    else:
        def _run_all():
            try:
                run_all_assessments()
            except Exception as exc:
                logger.error(f"Background assessment run error: {exc}")

        background_tasks.add_task(_run_all)
        message = "Assessment run initiated for all sites."

    return {"status": "started", "message": message}



# --- Gmail OAuth 2.0 Registration Routes -----------------------------------

@app.get("/auth/google")
def google_oauth_login(request: Request):
    """
    Redirects user to Google OAuth 2.0 authorization screen.
    Includes access_type=offline and prompt=consent to ensure a Refresh Token is returned.
    """
    if not config.GMAIL_CLIENT_ID:
        raise HTTPException(
            status_code=400,
            detail="GMAIL_CLIENT_ID is not set in Render environment variables."
        )

    redirect_uri = config.OAUTH_REDIRECT_URI
    if not redirect_uri:
        redirect_uri = str(request.url_for("oauth2callback"))

    params = {
        "client_id": config.GMAIL_CLIENT_ID,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "scope": "https://www.googleapis.com/auth/gmail.send https://www.googleapis.com/auth/userinfo.email",
        "access_type": "offline",
        "prompt": "consent"
    }

    url = f"https://accounts.google.com/o/oauth2/v2/auth?{urllib.parse.urlencode(params)}"
    return RedirectResponse(url=url)


@app.get("/oauth2callback")
def oauth2callback(request: Request, code: Optional[str] = None, error: Optional[str] = None):
    """
    Callback endpoint for Google OAuth 2.0.
    Exchanges authorization code for access_token & refresh_token, then stores them in the DB.
    """
    if error:
        logger.error(f"Google OAuth authorization error: {error}")
        return RedirectResponse(url=f"/?oauth_error={urllib.parse.quote(error)}")

    if not code:
        raise HTTPException(status_code=400, detail="Missing authorization code.")

    redirect_uri = config.OAUTH_REDIRECT_URI
    if not redirect_uri:
        redirect_uri = str(request.url_for("oauth2callback"))

    token_url = "https://oauth2.googleapis.com/token"
    token_payload = {
        "client_id": config.GMAIL_CLIENT_ID,
        "client_secret": config.GMAIL_CLIENT_SECRET,
        "code": code,
        "grant_type": "authorization_code",
        "redirect_uri": redirect_uri,
    }

    try:
        res = requests.post(token_url, data=token_payload, timeout=15)
        if res.status_code != 200:
            logger.error(f"Failed token exchange ({res.status_code}): {res.text}")
            return RedirectResponse(url=f"/?oauth_error={urllib.parse.quote('Token exchange failed')}")

        tokens = res.json()
        access_token = tokens.get("access_token")
        refresh_token = tokens.get("refresh_token")
        expires_in = tokens.get("expires_in", 3600)

        user_email = None
        if access_token:
            try:
                user_info_res = requests.get(
                    "https://www.googleapis.com/oauth2/v2/userinfo",
                    headers={"Authorization": f"Bearer {access_token}"},
                    timeout=5
                )
                if user_info_res.status_code == 200:
                    user_email = user_info_res.json().get("email")
            except Exception as e:
                logger.warning(f"Could not fetch user email: {e}")

        # Persist tokens into database so future cron runs and mail sends work automatically
        db.save_oauth_tokens(
            access_token=access_token,
            refresh_token=refresh_token,
            expires_in=expires_in,
            user_email=user_email
        )
        logger.info(f"Gmail OAuth registration successful for {user_email or 'authenticated account'}.")
        return RedirectResponse(url="/?oauth_success=1")

    except Exception as exc:
        logger.error(f"Exception during OAuth callback processing: {exc}")
        return RedirectResponse(url=f"/?oauth_error={urllib.parse.quote(str(exc))}")


@app.get("/api/oauth/status")
def get_oauth_status():
    """Returns the current Gmail OAuth registration status."""
    token_data = db.get_oauth_tokens() or {}
    has_access = bool(token_data.get("access_token"))
    has_refresh = bool(token_data.get("refresh_token") or config.GMAIL_REFRESH_TOKEN)
    user_email = token_data.get("user_email") or config.EMAIL_FROM
    updated_at = token_data.get("updated_at")

    is_registered = has_access or has_refresh

    return {
        "registered": is_registered,
        "user_email": user_email if is_registered else None,
        "updated_at": updated_at.strftime("%Y-%m-%d %H:%M:%S UTC") if updated_at else None,
        "has_client_id": bool(config.GMAIL_CLIENT_ID)
    }


if __name__ == "__main__":
    import uvicorn
    port = int(os.getenv("PORT", "8000"))
    uvicorn.run("app:app", host="0.0.0.0", port=port, reload=True)

