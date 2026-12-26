"""
app.py
------
FastAPI Web GUI and Application Server for Site Monitor.

Authentication
--------------
Google OAuth 2.0 is the only login mechanism.  PIN login, the
X-Access-Pin header, and Bearer-PIN access have been removed.

The middleware reads a signed session cookie that embeds the user_id.
Every request to a protected route resolves the user and checks:
  1. The session token is valid and not expired.
  2. The user record is active (deactivation takes effect immediately).

New OAuth flow
--------------
  GET  /auth/google       → redirect to Google with state + PKCE
  GET  /oauth2callback    → verify state, verify ID token, enforce allowlist,
                            save encrypted refresh token, issue session cookie
  GET  /logout            → delete session cookie
"""

import os
import re
import logging
import urllib.parse
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Optional

import requests
from fastapi import FastAPI, Request, HTTPException, BackgroundTasks, Depends
from fastapi.responses import HTMLResponse, FileResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel
from apscheduler.schedulers.background import BackgroundScheduler

import config
import db
import mailer
import report
import runner
from auth import (
    build_authorization_url,
    create_session_token,
    exchange_code,
    parse_oauth_cookie_value,
    verify_id_token,
    verify_password,
    verify_session_token,
    STATE_COOKIE_NAME,
)
from checks import run_all_checks
from pdf_report import generate_pdf_report


logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("site_monitor_gui")


# ---------------------------------------------------------------------------
# Lifespan — startup validation + scheduler
# ---------------------------------------------------------------------------

scheduler = BackgroundScheduler(timezone="UTC")


def _upgrade_database_schema() -> None:
    """Apply pending Alembic migrations before startup code accesses tables."""
    from alembic import command
    from alembic.config import Config as AlembicConfig

    alembic_config = AlembicConfig(os.path.join(os.path.dirname(__file__), "alembic.ini"))
    command.upgrade(alembic_config, "head")


@asynccontextmanager
async def lifespan(fastapi_app: FastAPI):
    # Refuse to start if required env vars are absent
    config.validate_required_env()

    # Ensure the runtime DATABASE_URL has the current schema before querying it.
    _upgrade_database_schema()

    # Seed the first admin if the users table is empty
    db.seed_admin_if_missing()

    # Load last known results so the dashboard isn't blank after a restart
    _load_latest_results_from_db()

    # Start scheduled jobs
    run_hour = int(os.getenv("DAILY_RUN_HOUR_UTC", "20"))
    scheduler.add_job(
        _scheduled_daily_run, "cron", hour=run_hour, minute=0, id="daily_check_job"
    )
    scheduler.start()
    logger.info("APScheduler started. Daily check at %02d:00 UTC.", run_hour)

    yield

    scheduler.shutdown()


app = FastAPI(title="Site Monitor Dashboard", version="3.0", lifespan=lifespan)


# ---------------------------------------------------------------------------
# Directories
# ---------------------------------------------------------------------------

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
TEMPLATES_DIR = os.path.join(BASE_DIR, "templates")
STATIC_DIR = os.path.join(BASE_DIR, "static")
REPORTS_DIR = os.path.join(BASE_DIR, "reports")

for _d in (TEMPLATES_DIR, STATIC_DIR, REPORTS_DIR):
    os.makedirs(_d, exist_ok=True)

app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
templates = Jinja2Templates(directory=TEMPLATES_DIR)


# ---------------------------------------------------------------------------
# Auth helpers
# ---------------------------------------------------------------------------

def _get_session_user(request: Request) -> Optional[dict]:
    """
    Return the active user dict for this request, or None.
    Checks the session cookie, resolves the user_id, and verifies is_active.
    """
    token = request.cookies.get(config.SESSION_COOKIE_NAME)
    if not token:
        return None
    user_id = verify_session_token(token)
    if not user_id:
        return None
    user = db.get_user_by_id(user_id)
    if not user or not user.get("is_active"):
        return None
    return user


def _require_auth(request: Request) -> dict:
    """FastAPI dependency — returns the current user or raises 401/redirect."""
    user = _get_session_user(request)
    if not user:
        raise HTTPException(status_code=401, detail="Authentication required.")
    return user


def _require_admin(request: Request) -> dict:
    """FastAPI dependency — returns the user only if they are an admin."""
    user = _require_auth(request)
    if user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Admin access required.")
    return user


# ---------------------------------------------------------------------------
# Auth middleware — protects every path except public ones
# ---------------------------------------------------------------------------

PUBLIC_EXACT = {"/login", "/logout", "/oauth2callback", "/auth/google"}
PUBLIC_PREFIXES = ("/static/", "/favicon.ico")


@app.middleware("http")
async def auth_gatekeeper(request: Request, call_next):
    path = request.url.path

    if path in PUBLIC_EXACT or any(path.startswith(p) for p in PUBLIC_PREFIXES):
        return await call_next(request)

    user = _get_session_user(request)
    if not user:
        if path.startswith("/api/"):
            return JSONResponse(
                status_code=401,
                content={"status": "error", "message": "Authentication required."},
            )
        return RedirectResponse(url="/login", status_code=303)

    return await call_next(request)


# ---------------------------------------------------------------------------
# Runtime state (overrides are persisted in the database)
# ---------------------------------------------------------------------------

runtime_state: dict = {
    "is_checking": False,
    "last_check_time": None,
    "current_results": [],
}


# ---------------------------------------------------------------------------
# Scheduled job
# ---------------------------------------------------------------------------

def _on_checks_complete(raw_results: list[dict]) -> list[dict]:
    formatted = _format_results(raw_results)
    runtime_state["current_results"] = formatted
    runtime_state["last_check_time"] = datetime.now(timezone.utc).isoformat()
    now = datetime.now(timezone.utc)
    pdf_path = os.path.join(REPORTS_DIR, f"daily_report_{now.strftime('%Y-%m-%d')}.pdf")
    generate_pdf_report(formatted, output_filename=pdf_path, report_type="Daily", report_date=now)
    return formatted


def _scheduled_daily_run():
    logger.info("Executing scheduled daily combined run…")
    try:
        outcome = runner.run_combined_monitor_job(
            triggered_by="scheduler",
            on_checks_complete=_on_checks_complete,
            run_assessments_async=False,
        )
        if outcome.get("status") == "busy":
            logger.warning("Scheduled daily run skipped because another run is already active.")
            return

        now = datetime.now(timezone.utc)
        pdf_path = os.path.join(REPORTS_DIR, f"daily_report_{now.strftime('%Y-%m-%d')}.pdf")
        formatted = runtime_state["current_results"]

        if os.getenv("AUTO_SEND_EMAIL", "1").lower() in ("1", "true", "yes"):
            html_body = report.build_daily_report_html(formatted)
            subject = f"Daily Website Monitoring Report — {now.strftime('%d %b %Y')}"
            _send_scheduled_email(subject, html_body, config.EMAIL_TO, pdf_path)
    except Exception as exc:
        logger.error("Error in scheduled daily run: %s", exc, exc_info=True)


def _send_scheduled_email(subject, html_body, to, attachment_path):
    try:
        mailer.send_email(
            subject=subject, html_body=html_body, to=to, attachment_path=attachment_path
        )
        db.save_report_history("Daily", to, attachment_path, "SENT")
        db.log_audit_event("report_sent", user=None, target="Daily", details=f"to={to} (scheduled)")
        logger.info("Scheduled email sent to %s.", to)
    except Exception as exc:
        logger.error("Scheduled email failed: %s", exc)
        db.save_report_history("Daily", to, attachment_path, "FAILED")
        db.log_audit_event("report_failed", user=None, target="Daily", details=f"to={to} (scheduled): {exc}")


def _load_latest_results_from_db():
    try:
        rows = db.get_today_results() or db.get_week_results()
        if rows:
            seen: set = set()
            latest = []
            for r in reversed(rows):
                url = getattr(r, "url", "")
                if url not in seen:
                    seen.add(url)
                    latest.append(r)
            latest.reverse()
            runtime_state["current_results"] = _format_results(latest)
            runtime_state["last_check_time"] = datetime.now(timezone.utc).isoformat()
    except Exception as exc:
        logger.warning("Could not load initial DB results: %s", exc)


def _format_results(raw_results):
    try:
        overrides_by_url = db.get_all_overrides()
    except Exception:
        overrides_by_url = {}

    try:
        sites_by_url = {s["url"]: s["id"] for s in db.get_all_sites()}
    except Exception:
        sites_by_url = {}

    formatted = []
    for r in raw_results:
        if isinstance(r, dict):
            item = dict(r)
            ts_val = r.get("timestamp")
        else:
            ts_val = getattr(r, "timestamp", None)
            item = {
                "site_id": getattr(r, "site_id", None),
                "site_name": getattr(r, "site_name", "Unknown"),
                "url": getattr(r, "url", ""),
                "ssl_expiry": getattr(r, "ssl_expiry", None),
                "domain_expiry": getattr(r, "domain_expiry", None),
                "is_up": getattr(r, "is_up", True),
                "error_message": getattr(r, "error_message", None),
                "response_time_ms": getattr(r, "response_time_ms", None),
            }

        if isinstance(ts_val, datetime):
            item["last_check_time"] = ts_val.isoformat()
        elif isinstance(ts_val, str) and ts_val:
            item["last_check_time"] = ts_val
        else:
            item.setdefault("last_check_time", runtime_state.get("last_check_time"))

        url = item.get("url")
        if "id" not in item or not item["id"]:
            if item.get("site_id") is not None:
                item["id"] = item["site_id"]
            elif url in sites_by_url:
                item["id"] = sites_by_url[url]

        sid = item.get("id")
        if sid is not None:
            item["has_snapshot"] = True
            item["snapshot_url"] = f"/api/sites/{sid}/snapshot"
        else:
            item["has_snapshot"] = False
            item["snapshot_url"] = None

        if url in overrides_by_url:
            ov = overrides_by_url[url]
            item["override_threat"] = ov.get("override_threat")
            if ov.get("is_up") is not None:
                item["is_up"] = ov["is_up"]
            if ov.get("is_bot_defender") is not None:
                item["is_bot_defender"] = ov["is_bot_defender"]
        else:
            item.setdefault("override_threat", None)
            item.setdefault("is_bot_defender", False)
            err = item.get("error_message") or ""
            if "403" in err or "Cloudflare" in err or "Bot" in err:
                item["is_bot_defender"] = True

        for field in ("ssl_expiry", "domain_expiry"):
            if isinstance(item.get(field), datetime):
                item[field] = item[field].strftime("%Y-%m-%d")

        formatted.append(item)
    return formatted


# ---------------------------------------------------------------------------
# API models
# ---------------------------------------------------------------------------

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
    report_type: str = "Daily"
    recipient: Optional[str] = None


class AddUserRequest(BaseModel):
    email: str
    name: Optional[str] = None
    role: str = "member"
    password: Optional[str] = None


class UpdateUserRequest(BaseModel):
    name: Optional[str] = None
    role: Optional[str] = None
    is_active: Optional[bool] = None
    password: Optional[str] = None


class SetSenderRequest(BaseModel):
    user_id: Optional[int] = None


# ---------------------------------------------------------------------------
# Auth routes
# ---------------------------------------------------------------------------

@app.get("/login", response_class=HTMLResponse)
def get_login_page(request: Request):
    if _get_session_user(request):
        return RedirectResponse(url="/", status_code=303)
    oauth_error = request.query_params.get("error")
    notice = request.query_params.get("notice")
    return templates.TemplateResponse(
        request, "login.html", {"oauth_error": oauth_error, "notice": notice}
    )


def _is_https_request(request: Request) -> bool:
    """Return True when the request arrived over HTTPS (directly or via proxy)."""
    forwarded_proto = request.headers.get("x-forwarded-proto", "")
    if forwarded_proto:
        return forwarded_proto.split(",")[0].strip().lower() == "https"
    return request.url.scheme == "https"


@app.post("/login")
async def post_login(request: Request):
    """Email/password sign-in. Sets the same session cookie as Google OAuth."""
    raw_body = (await request.body()).decode("utf-8", errors="replace")
    form = urllib.parse.parse_qs(raw_body)
    email = (form.get("email") or [""])[0]
    password = (form.get("password") or [""])[0]
    clean_email = (email or "").lower().strip()
    auth_row = db.get_user_auth_by_email(clean_email) if clean_email else None
    if not auth_row or not verify_password(password, auth_row.get("password_hash")):
        logger.warning("Password sign-in failed for %s.", clean_email)
        return RedirectResponse(url="/login?error=invalid_credentials", status_code=303)

    if not auth_row.get("is_active"):
        logger.warning("Password sign-in rejected for deactivated account: %s", clean_email)
        return RedirectResponse(url="/login?error=account_inactive", status_code=303)

    session_token = create_session_token(auth_row["id"])
    response = RedirectResponse(url="/", status_code=303)
    response.set_cookie(
        key=config.SESSION_COOKIE_NAME,
        value=session_token,
        max_age=config.SESSION_MAX_AGE_DAYS * 86400,
        httponly=True,
        samesite="lax",
        secure=_is_https_request(request),
        path="/",
    )
    db.log_audit_event("login_password", user=db.get_user_by_id(auth_row["id"]), target=clean_email)
    logger.info("User %s signed in with email and password.", clean_email)
    return response


def _normalize_report_type(report_type: str) -> str:
    """Restrict report_type to 'Daily' or 'Weekly'."""
    normalized = (report_type or "").strip().capitalize()
    if normalized not in ("Daily", "Weekly"):
        raise HTTPException(
            status_code=400,
            detail="Invalid report_type. Must be 'Daily' or 'Weekly'.",
        )
    return normalized


@app.get("/auth/google")
def google_oauth_start(request: Request):
    """Redirect to Google consent screen."""
    if not config.GMAIL_CLIENT_ID:
        raise HTTPException(status_code=400, detail="GMAIL_CLIENT_ID is not configured.")

    redirect_uri = _oauth_redirect_uri(request)
    url, cookie_value = build_authorization_url(redirect_uri)

    response = RedirectResponse(url=url)
    response.set_cookie(
        key=STATE_COOKIE_NAME,
        value=cookie_value,
        max_age=600,
        httponly=True,
        samesite="lax",
        secure=_is_https_request(request),
        path="/",
    )
    return response


@app.get("/oauth2callback")
def oauth2callback(
    request: Request,
    code: Optional[str] = None,
    state: Optional[str] = None,
    error: Optional[str] = None,
):
    """
    Google OAuth callback.
    Security steps in order:
      1. Reject errors from Google.
      2. Validate state + PKCE from the signed cookie.
      3. Exchange the code for tokens using the code_verifier.
      4. Verify the ID token server-side (signature + audience + expiry).
      5. Reject any email not in the users table (or not matching ADMIN_EMAIL
         when no admins exist yet).
      6. Store encrypted refresh token, issue session cookie.
    """
    # 1. Google returned an error
    if error:
        logger.warning("Google OAuth error: %s", error)
        return RedirectResponse(
            url=f"/login?error={urllib.parse.quote(error)}", status_code=303
        )

    if not code:
        return RedirectResponse(url="/login?error=missing_code", status_code=303)

    # 2. Validate state + PKCE
    raw_cookie = request.cookies.get(STATE_COOKIE_NAME)
    if not raw_cookie:
        logger.warning("OAuth callback: state cookie missing.")
        return RedirectResponse(url="/login?error=state_missing", status_code=303)

    parsed = parse_oauth_cookie_value(raw_cookie)
    if parsed is None:
        logger.warning("OAuth callback: state cookie invalid or expired.")
        return RedirectResponse(url="/login?error=state_invalid", status_code=303)

    expected_state, code_verifier = parsed
    if not state or state != expected_state:
        logger.warning("OAuth callback: state mismatch (CSRF).")
        return RedirectResponse(url="/login?error=state_mismatch", status_code=303)

    # 3. Exchange code
    redirect_uri = _oauth_redirect_uri(request)
    try:
        tokens = exchange_code(code, redirect_uri, code_verifier)
    except RuntimeError as exc:
        logger.error("Token exchange failed: %s", exc)
        return RedirectResponse(
            url=f"/login?error={urllib.parse.quote('token_exchange_failed')}",
            status_code=303,
        )

    # 4. Verify ID token
    id_token_str = tokens.get("id_token")
    if not id_token_str:
        logger.error("No id_token in token response.")
        return RedirectResponse(url="/login?error=no_id_token", status_code=303)

    try:
        claims = verify_id_token(id_token_str)
    except (ValueError, Exception) as exc:
        logger.warning("ID token verification failed: %s", exc)
        return RedirectResponse(url="/login?error=id_token_invalid", status_code=303)

    email = claims.get("email", "").lower().strip()
    name = claims.get("name") or claims.get("email", "")

    # 5. Allowlist check
    user = db.get_user_by_email(email)
    if user is None:
        # Bootstrap path: no admins exist yet and this is the ADMIN_EMAIL
        if not db.admin_exists() and config.ADMIN_EMAIL.lower().strip() == email:
            user = db.create_or_update_user(email=email, name=name, role="admin")
            logger.info("Bootstrap: first admin created for %s.", email)
        elif email in config.ALLOWED_EMAILS:
            user = db.create_or_update_user(email=email, name=name, role="member")
            logger.info("Allowlisted member created for %s.", email)
        else:
            logger.warning("Sign-in rejected for unlisted email: %s", email)
            return RedirectResponse(url="/login?error=not_authorised", status_code=303)

    if not user.get("is_active"):
        logger.warning("Sign-in rejected for deactivated account: %s", email)
        return RedirectResponse(url="/login?error=account_inactive", status_code=303)

    # Refresh name from Google on every login
    db.create_or_update_user(email=email, name=name)

    # 6. Persist encrypted tokens
    access_token = tokens.get("access_token")
    refresh_token = tokens.get("refresh_token")
    expires_in = tokens.get("expires_in", 3600)
    scopes = tokens.get("scope", "")
    gmail_granted = "gmail.send" in scopes

    db.save_oauth_tokens(
        user_id=user["id"],
        access_token=access_token,
        refresh_token_plaintext=refresh_token,
        expires_in=expires_in,
        scopes=scopes,
        gmail_granted=gmail_granted,
    )

    # Issue session cookie — clear the state cookie
    session_token = create_session_token(user["id"])
    max_age = config.SESSION_MAX_AGE_DAYS * 86400

    response = RedirectResponse(url="/", status_code=303)
    response.set_cookie(
        key=config.SESSION_COOKIE_NAME,
        value=session_token,
        max_age=max_age,
        httponly=True,
        samesite="lax",
        secure=_is_https_request(request),
        path="/",
    )
    response.delete_cookie(STATE_COOKIE_NAME, path="/")

    if not gmail_granted:
        logger.warning("User %s signed in but Gmail permission was not granted.", email)
    else:
        logger.info("User %s signed in successfully.", email)

    return response


@app.get("/logout")
@app.post("/logout")
def handle_logout():
    response = RedirectResponse(url="/login", status_code=303)
    response.delete_cookie(config.SESSION_COOKIE_NAME, path="/")
    return response


def _oauth_redirect_uri(request: Request) -> str:
    if config.OAUTH_REDIRECT_URI:
        return config.OAUTH_REDIRECT_URI
    return str(request.url_for("oauth2callback"))


# ---------------------------------------------------------------------------
# Dashboard
# ---------------------------------------------------------------------------

@app.get("/", response_class=HTMLResponse)
def get_dashboard(request: Request):
    user = _get_session_user(request)
    return templates.TemplateResponse(
        request,
        "index.html",
        {
            "email_to": config.EMAIL_TO,
            "smtp_user": config.SMTP_USERNAME,
            "current_user": user,
        },
    )


# ---------------------------------------------------------------------------
# API — status
# ---------------------------------------------------------------------------

@app.get("/api/status")
def get_status(user: dict = Depends(_require_auth)):
    jobs = scheduler.get_jobs()
    next_run = None
    if jobs:
        nr = getattr(jobs[0], "next_run_time", None)
        if nr:
            next_run = nr.isoformat()

    results = runtime_state["current_results"]
    total = len(results)
    up_count = sum(1 for r in results if r.get("is_up") and not r.get("override_threat"))
    overridden = sum(1 for r in results if r.get("override_threat"))
    down_count = sum(1 for r in results if not r.get("is_up") and not r.get("override_threat"))
    bot_count = sum(1 for r in results if r.get("is_bot_defender"))

    sender_warning = None
    if user.get("role") == "admin":
        try:
            sender_warning = db.get_sender_status().get("warning")
        except Exception:
            sender_warning = None

    try:
        snapshot_times = {str(k): v for k, v in db.get_snapshot_timestamps().items()}
    except Exception:
        snapshot_times = {}

    run_info = runner.get_run_status()
    return {
        "is_checking": run_info["is_checking"],
        "is_assessing": run_info["is_assessing"],
        "is_running": run_info["is_running"],
        "run_phase": run_info["phase"],
        "per_site_status": run_info["per_site_status"],
        "last_check_time": run_info["last_check_time"] or runtime_state["last_check_time"],
        "next_scheduled_run": next_run,
        "recipient_email": config.EMAIL_TO,
        "sender_email": config.SMTP_USERNAME,
        "sender_warning": sender_warning,
        "current_user": {"email": user["email"], "role": user["role"], "name": user.get("name")},
        "snapshot_times": snapshot_times,
        "summary": {
            "total": total,
            "up": up_count,
            "overridden": overridden,
            "down": down_count,
            "bot_defender": bot_count,
        },
        "results": results,
    }


@app.get("/api/run/status")
def get_run_status_api(user: dict = Depends(_require_auth)):
    return runner.get_run_status()


# ---------------------------------------------------------------------------
# API — sites  (add/delete require admin)
# ---------------------------------------------------------------------------

def _run_combined_worker(triggered_by: str = "manual"):
    try:
        outcome = runner.run_combined_monitor_job(
            triggered_by=triggered_by,
            on_checks_complete=_on_checks_complete,
            run_assessments_async=True,
        )
        if outcome.get("status") == "busy":
            logger.info("Skipped overlapping run requested by %s.", triggered_by)
    except Exception as exc:
        logger.error("Error during combined check/assessment run: %s", exc)


@app.post("/api/sites")
def add_new_site(
    req: AddSiteRequest,
    background_tasks: BackgroundTasks,
    user: dict = Depends(_require_admin),
):
    try:
        new_site = db.add_site(name=req.name, url=req.url, domain=req.domain)
        db.log_audit_event(
            "site_added",
            user=user,
            target=new_site["name"],
            details=f"url={new_site['url']}",
        )
        if not runner.is_run_active():
            background_tasks.add_task(_run_combined_worker, user["email"])
        return {
            "status": "success",
            "message": f"Successfully registered '{new_site['name']}'!",
            "site": new_site,
        }
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        logger.error("Error adding site: %s", exc)
        raise HTTPException(status_code=500, detail=f"Failed to add site: {exc}")


@app.get("/api/sites")
def list_sites(user: dict = Depends(_require_auth)):
    return {"sites": db.get_all_sites()}


@app.get("/api/sites/{site_id}/snapshot")
def get_site_snapshot_api(site_id: int, user: dict = Depends(_require_auth)):
    snap = db.get_site_snapshot(site_id)
    if not snap:
        raise HTTPException(status_code=404, detail="No snapshot available for this site.")
    image_bytes, content_type, _captured_at = snap
    return Response(
        content=image_bytes,
        media_type=content_type,
        headers={"Cache-Control": "private, max-age=300"},
    )


@app.get("/api/sites/{site_id}/details")
def get_site_details_api(site_id: int, user: dict = Depends(_require_auth)):
    site = next((s for s in db.get_all_sites() if s["id"] == site_id), None)
    if not site:
        raise HTTPException(status_code=404, detail="Site not found.")
    latest = db.get_latest_assessment_for_site_id(site_id)
    if latest is None:
        latest = db.get_latest_assessment_for_site(site["name"])
    history = db.get_assessment_history_by_site_id(site_id, limit=30)
    if not history:
        history = db.get_assessment_history(site["name"], limit=30)
    return {
        "site": site,
        "latest_assessment": latest,
        "history": history,
    }


@app.delete("/api/sites/{site_id}")
def remove_site(site_id: int, user: dict = Depends(_require_admin)):
    site = next((s for s in db.get_all_sites() if s["id"] == site_id), None)
    if not site or not db.delete_site(site_id):
        raise HTTPException(status_code=404, detail="Site not found.")
    db.log_audit_event(
        "site_deleted",
        user=user,
        target=site["name"],
        details=f"id={site_id}, url={site['url']}",
    )
    return {"status": "success", "message": "Site removed from monitoring list."}


@app.post("/api/run-check")
def trigger_manual_check(
    background_tasks: BackgroundTasks,
    user: dict = Depends(_require_auth),
):
    if runner.is_run_active():
        return {"status": "busy", "message": "A check or assessment run is already in progress."}
    db.log_audit_event("check_started", user=user, target="all_sites")
    background_tasks.add_task(_run_combined_worker, user["email"])
    return {"status": "started", "message": "Website check and assessment run started."}


@app.post("/api/override")
def apply_override(req: OverrideRequest, user: dict = Depends(_require_auth)):
    is_reset = (
        req.override_threat is None
        and req.is_up is None
        and req.is_bot_defender is None
    )
    if is_reset:
        db.delete_site_override(req.url)
        db.log_audit_event("override_cleared", user=user, target=req.url)
    else:
        db.set_site_override(
            url=req.url,
            override_threat=req.override_threat,
            is_up=req.is_up,
            is_bot_defender=req.is_bot_defender,
            updated_by_user_id=user["id"],
        )
        db.log_audit_event(
            "override_applied",
            user=user,
            target=req.url,
            details=f"threat={req.override_threat!r}, is_up={req.is_up}, bot={req.is_bot_defender}",
        )

    for r in runtime_state["current_results"]:
        if r.get("url") == req.url:
            if is_reset:
                r["override_threat"] = None
            else:
                if req.override_threat is not None:
                    r["override_threat"] = req.override_threat
                if req.is_up is not None:
                    r["is_up"] = req.is_up
                if req.is_bot_defender is not None:
                    r["is_bot_defender"] = req.is_bot_defender

    now = datetime.now(timezone.utc)
    pdf_path = os.path.join(REPORTS_DIR, f"daily_report_{now.strftime('%Y-%m-%d')}.pdf")
    generate_pdf_report(
        runtime_state["current_results"],
        output_filename=pdf_path,
        report_type="Daily",
        report_date=now,
    )
    return {"status": "success", "message": f"Override applied for {req.url}"}


# ---------------------------------------------------------------------------
# API — PDF / email reports
# ---------------------------------------------------------------------------

@app.get("/api/pdf/latest")
def get_latest_pdf(report_type: str = "Daily", user: dict = Depends(_require_auth)):
    report_type = _normalize_report_type(report_type)
    now = datetime.now(timezone.utc)
    pdf_path = os.path.join(
        REPORTS_DIR, f"{report_type.lower()}_report_{now.strftime('%Y-%m-%d')}.pdf"
    )
    if not os.path.exists(pdf_path):
        results = runtime_state["current_results"] or _format_results(
            db.get_today_results() or db.get_week_results()
        )
        generate_pdf_report(
            results, output_filename=pdf_path, report_type=report_type, report_date=now
        )
    return FileResponse(
        pdf_path, media_type="application/pdf", filename=os.path.basename(pdf_path)
    )


# Keep the plain-text body small so mailto: links are not cut off by mail apps.
_MAILTO_BODY_MAX = 1200


def _short_text(text, limit: int) -> str:
    text = " ".join(str(text or "").split())
    return text if len(text) <= limit else text[: limit - 1] + "..."


def _parse_report_date(value) -> Optional[datetime]:
    if not value:
        return None
    if isinstance(value, datetime):
        dt = value
    else:
        try:
            dt = datetime.fromisoformat(str(value))
        except ValueError:
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def _compact_mailto_body(
    report_type: str, results: list[dict], pdf_filename: str, now: datetime
) -> str:
    """Build a short plain-text body that fits in a mailto: link."""
    latest = list(report._latest_per_site(results).values())
    total = len(latest)
    up = 0
    issues: list[str] = []
    expiring: list[str] = []

    for r in latest:
        name = _short_text(r.get("site_name") or r.get("url") or "Unknown", 32)
        if r.get("override_threat"):
            up += 1
        elif not r.get("is_up", True):
            err = r.get("error_message") or "No response"
            if r.get("is_bot_defender") or "403" in str(err):
                reason = "Bot Defender (403)"
            else:
                reason = _short_text(err, 50)
            issues.append(f"- {name}: DOWN - {reason}")
        else:
            up += 1

        for label, key in (("SSL", "ssl_expiry"), ("Domain", "domain_expiry")):
            dt = _parse_report_date(r.get(key))
            if dt is not None and (dt - now).days <= config.EXPIRY_WARNING_DAYS:
                expiring.append(f"- {name}: {label} expires {dt.strftime('%d %b %Y')}")

    if report_type == "Weekly":
        title = f"Weekly Website Monitoring Summary - {now.strftime('%d %b %Y')}"
    else:
        title = f"Daily Website Monitoring Report - {now.strftime('%d %b %Y')}"
    summary = (
        f"{total} sites | up: {up} | down: {len(issues)} | expiring soon: {len(expiring)}"
    )

    details: list[str] = []
    if issues:
        details.append("Issues:")
        details.extend(issues)
    if expiring:
        details.append("Expiring soon:")
        details.extend(expiring)
    if not details:
        details.append("No issues and nothing expiring soon.")

    footer = f"PDF: {pdf_filename} - download it from the dashboard to attach."
    head_lines = [title, summary]
    budget = _MAILTO_BODY_MAX - len("\n".join(head_lines)) - len(footer) - 20

    included: list[str] = []
    for line in details:
        if len(line) + 1 > budget:
            break
        included.append(line)
        budget -= len(line) + 1

    body_lines = head_lines + [""] + included
    remaining = len(details) - len(included)
    if remaining > 0:
        body_lines.append(f"...and {remaining} more - see the PDF.")
    body_lines.extend(["", footer])
    body = "\n".join(body_lines)
    if len(body) > _MAILTO_BODY_MAX:
        body = body[: _MAILTO_BODY_MAX - 3].rstrip() + "..."
    return body


@app.post("/api/send-email")
def send_email_report(req: SendEmailRequest, user: dict = Depends(_require_auth)):
    """Build the report and return a mailto: link instead of sending server-side.

    The browser opens the user's email app with subject and body filled in.
    A PDF cannot be attached through mailto:, so the PDF filename is included
    for the user to attach after downloading it from the dashboard.
    """
    now = datetime.now(timezone.utc)
    report_type = _normalize_report_type(req.report_type)
    recipient = (req.recipient or config.EMAIL_TO or "").strip()
    pdf_path = os.path.join(
        REPORTS_DIR, f"{report_type.lower()}_report_{now.strftime('%Y-%m-%d')}.pdf"
    )

    if report_type == "Weekly":
        rows = db.get_week_results()
        formatted = _format_results(rows) if rows else runtime_state["current_results"]
        generate_pdf_report(formatted, output_filename=pdf_path, report_type="Weekly", report_date=now)
        subject = f"Weekly Website Monitoring Summary Report — {now.strftime('%d %b %Y')}"
    else:
        formatted = runtime_state["current_results"]
        if not os.path.exists(pdf_path):
            generate_pdf_report(formatted, output_filename=pdf_path, report_type="Daily", report_date=now)
        subject = f"Daily Website Monitoring Report — {now.strftime('%d %b %Y')}"

    pdf_filename = os.path.basename(pdf_path)
    body = _compact_mailto_body(report_type, formatted, pdf_filename, now)
    mailto_url = (
        f"mailto:{urllib.parse.quote(recipient)}?"
        f"subject={urllib.parse.quote(subject)}&body={urllib.parse.quote(body)}"
    )
    db.log_audit_event("report_prepared", user=user, target=report_type, details=f"to={recipient}")
    return {
        "status": "success",
        "mode": "mailto",
        "mailto_url": mailto_url,
        "subject": subject,
        "body": body,
        "pdf_filename": pdf_filename,
        "message": f"Opening your email app with the {report_type} report ready for {recipient or 'your recipient'}. Attach {pdf_filename} for the PDF.",
    }


@app.get("/api/reports/history")
def get_report_history(user: dict = Depends(_require_auth)):
    try:
        return {"history": db.get_recent_reports(limit=20)}
    except Exception as exc:
        return {"history": [], "error": str(exc)}


# ---------------------------------------------------------------------------
# API — assessments
# ---------------------------------------------------------------------------

@app.get("/api/assessments")
def get_assessments(user: dict = Depends(_require_auth)):
    try:
        assessments = db.get_latest_assessments()
        return {"assessments": assessments, "total": len(assessments)}
    except Exception as exc:
        logger.error("Failed to fetch assessments: %s", exc)
        return JSONResponse(status_code=500, content={"error": str(exc)})


@app.get("/api/assessments/{site_name}")
def get_site_assessment(site_name: str, user: dict = Depends(_require_auth)):
    try:
        assessment = db.get_latest_assessment_for_site(site_name)
        if not assessment:
            raise HTTPException(
                status_code=404, detail=f"No assessment found for '{site_name}'."
            )
        return {"assessment": assessment}
    except HTTPException:
        raise
    except Exception as exc:
        return JSONResponse(status_code=500, content={"error": str(exc)})


@app.get("/api/assessments/{site_name}/history")
def get_site_assessment_history(
    site_name: str, limit: int = 30, user: dict = Depends(_require_auth)
):
    try:
        history = db.get_assessment_history(site_name, limit=limit)
        if not history:
            raise HTTPException(
                status_code=404, detail=f"No assessment history for '{site_name}'."
            )
        return {"site_name": site_name, "history": history, "total": len(history)}
    except HTTPException:
        raise
    except Exception as exc:
        return JSONResponse(status_code=500, content={"error": str(exc)})


@app.post("/api/assessments/run")
def trigger_assessments(
    background_tasks: BackgroundTasks,
    site_name: Optional[str] = None,
    user: dict = Depends(_require_auth),
):
    if runner.is_run_active():
        return {"status": "busy", "message": "A monitoring run is already in progress."}

    if site_name:
        target = next(
            (s for s in db.get_all_sites() if s["name"].lower() == site_name.lower()),
            None,
        )
        if not target:
            raise HTTPException(status_code=404, detail=f"No site named '{site_name}'.")
        if not runner.try_acquire_run_lock():
            return {"status": "busy", "message": "A monitoring run is already in progress."}

        from checks import assess_single_site

        def _run_single():
            try:
                assess_single_site(target)
            except Exception as exc:
                logger.error("Assessment error for %s: %s", site_name, exc)
            finally:
                runner.release_run_lock()

        background_tasks.add_task(_run_single)
        return {"status": "started", "message": f"Assessment started for {target['name']}."}

    background_tasks.add_task(_run_combined_worker, user["email"])
    return {"status": "started", "message": "Combined check and assessment run started for all sites."}


# ---------------------------------------------------------------------------
# API — OAuth / Gmail status
# ---------------------------------------------------------------------------

@app.get("/api/oauth/status")
def get_oauth_status(user: dict = Depends(_require_auth)):
    token_data = db.get_oauth_tokens(user["id"]) or {}
    has_token = bool(token_data.get("access_token") or token_data.get("refresh_token"))
    gmail_granted = token_data.get("gmail_granted", False)
    updated_at = token_data.get("updated_at")

    return {
        "registered": has_token,
        "gmail_granted": gmail_granted,
        "user_email": user["email"],
        "updated_at": updated_at.strftime("%Y-%m-%d %H:%M:%S UTC") if updated_at else None,
        "has_client_id": bool(config.GMAIL_CLIENT_ID),
    }


# ---------------------------------------------------------------------------
# API — Admin (users, scheduled sender, audit logs)
# ---------------------------------------------------------------------------

@app.get("/api/admin/users")
def admin_list_users(user: dict = Depends(_require_admin)):
    return {"users": db.list_users_with_gmail_status()}


@app.post("/api/admin/users")
def admin_add_user(req: AddUserRequest, user: dict = Depends(_require_admin)):
    try:
        created = db.add_user(email=req.email, name=req.name, role=req.role, password=req.password)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    db.log_audit_event(
        "user_added",
        user=user,
        target=created["email"],
        details=f"role={created['role']}",
    )
    return {"status": "success", "user": created}


@app.patch("/api/admin/users/{user_id}")
def admin_update_user(
    user_id: int, req: UpdateUserRequest, user: dict = Depends(_require_admin)
):
    try:
        updated = db.update_user_account(
            user_id=user_id,
            role=req.role,
            is_active=req.is_active,
            name=req.name,
            password=req.password,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    details = f"role={updated['role']}, is_active={updated['is_active']}"
    if req.password is not None:
        details += ", password reset"
    db.log_audit_event(
        "user_updated",
        user=user,
        target=updated["email"],
        details=details,
    )
    return {"status": "success", "user": updated}


@app.get("/api/admin/sender")
def admin_get_sender(user: dict = Depends(_require_admin)):
    return db.get_sender_status()


@app.put("/api/admin/sender")
def admin_set_sender(req: SetSenderRequest, user: dict = Depends(_require_admin)):
    try:
        selected = db.set_configured_sender_user_id(
            req.user_id, updated_by_user_id=user["id"]
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    target = selected["email"] if selected else "none"
    db.log_audit_event("sender_changed", user=user, target=target)
    return {"status": "success", **db.get_sender_status()}


@app.get("/api/admin/audit")
def admin_get_audit_logs(limit: int = 50, user: dict = Depends(_require_admin)):
    return {"logs": db.get_audit_logs(limit=limit)}


# ---------------------------------------------------------------------------
# Entrypoint
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import uvicorn
    port = int(os.getenv("PORT", "8000"))
    uvicorn.run("app:app", host="0.0.0.0", port=port, reload=True)
