"""
db.py
-----
Storage layer using PostgreSQL (or SQLite as fallback for local dev/tests).

Schema changes in this release
--------------------------------
- ``users``        — email, name, role (admin/member), is_active, timestamps.
- ``oauth_tokens`` — now carries a ``user_id`` FK and stores an *encrypted*
                     refresh token (plaintext never touches the DB).
- ``monitored_sites`` — unchanged.
- All other tables   — unchanged.

Alembic manages migrations; create_all is intentionally kept for SQLite
(test/dev) only.  In production (PostgreSQL) Alembic must be run explicitly.
"""

import os
import json
import threading
from enum import Enum
from datetime import datetime, timedelta, timezone

from urllib.parse import urlparse
from sqlalchemy import (
    Boolean, Column, DateTime, Float, ForeignKey,
    Integer, LargeBinary, String, Text, create_engine,
)
from sqlalchemy.orm import declarative_base, sessionmaker

import config

Base = declarative_base()


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------

class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, autoincrement=True)
    email = Column(String, nullable=False, unique=True, index=True)
    name = Column(String, nullable=True)
    role = Column(String, nullable=False, default="member")   # "admin" | "member"
    is_active = Column(Boolean, nullable=False, default=True)
    # PBKDF2 hash for email/password login; NULL when the user has no password.
    password_hash = Column(String, nullable=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    updated_at = Column(
        DateTime,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )


class MonitoredSite(Base):
    __tablename__ = "monitored_sites"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String, nullable=False)
    url = Column(String, nullable=False, unique=True)
    domain = Column(String, nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


class CheckResult(Base):
    __tablename__ = "check_results"

    id = Column(Integer, primary_key=True, autoincrement=True)
    site_id = Column(Integer, ForeignKey("monitored_sites.id", ondelete="SET NULL"), nullable=True, index=True)
    timestamp = Column(DateTime, default=lambda: datetime.now(timezone.utc), index=True)

    site_name = Column(String, index=True)
    url = Column(String)

    is_up = Column(Boolean)
    http_status = Column(Integer, nullable=True)
    response_time_ms = Column(Float, nullable=True)
    is_slow = Column(Boolean, default=False)
    error_message = Column(String, nullable=True)

    ssl_expiry = Column(DateTime, nullable=True)
    ssl_error = Column(String, nullable=True)

    domain_expiry = Column(DateTime, nullable=True)
    domain_error = Column(String, nullable=True)


class ReportHistory(Base):
    __tablename__ = "report_history"

    id = Column(Integer, primary_key=True, autoincrement=True)
    timestamp = Column(DateTime, default=lambda: datetime.now(timezone.utc), index=True)
    report_type = Column(String)       # "Daily" or "Weekly"
    recipient = Column(String)
    pdf_path = Column(String)
    pdf_bytes = Column(LargeBinary, nullable=True)
    status = Column(String)            # "SENT", "CANCELLED", etc.


class OAuthToken(Base):
    """One row per authenticated user. Refresh token is stored encrypted."""
    __tablename__ = "oauth_tokens"

    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True, unique=True, index=True)
    access_token = Column(String, nullable=True)
    # Fernet-encrypted refresh token; never stored in plaintext.
    refresh_token_enc = Column(String, nullable=True)
    expires_at = Column(DateTime, nullable=True)
    # Scopes granted — stored as space-separated string.
    scopes = Column(String, nullable=True)
    # Whether Gmail permission was successfully granted.
    gmail_granted = Column(Boolean, default=False)
    updated_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


class AssessmentRun(Base):
    __tablename__ = "assessment_runs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    site_id = Column(Integer, ForeignKey("monitored_sites.id", ondelete="SET NULL"), nullable=True, index=True)
    timestamp = Column(DateTime, default=lambda: datetime.now(timezone.utc), index=True)

    site_name = Column(String, index=True)
    url = Column(String)
    domain = Column(String)

    overall_score = Column(Float, nullable=True)
    overall_status = Column(String, default="unknown")

    availability_score = Column(Float, nullable=True)
    performance_score = Column(Float, nullable=True)
    security_score = Column(Float, nullable=True)
    dns_score = Column(Float, nullable=True)
    ssl_score = Column(Float, nullable=True)
    malware_status = Column(String, nullable=True)

    categories_json = Column(Text, nullable=True)
    total_findings = Column(Integer, default=0)


class AssessmentFindingRecord(Base):
    __tablename__ = "assessment_findings"

    id = Column(Integer, primary_key=True, autoincrement=True)
    site_id = Column(Integer, ForeignKey("monitored_sites.id", ondelete="SET NULL"), nullable=True, index=True)
    run_id = Column(Integer, index=True)
    timestamp = Column(DateTime, default=lambda: datetime.now(timezone.utc))

    site_name = Column(String, index=True)
    category = Column(String)
    severity = Column(String)
    description = Column(String)
    affected_component = Column(String)
    evidence = Column(Text, nullable=True)
    remediation = Column(Text, nullable=True)
    provider = Column(String)


class AppSetting(Base):
    __tablename__ = "app_settings"

    key = Column(String, primary_key=True)
    value = Column(Text, nullable=True)
    updated_by_user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    updated_at = Column(
        DateTime,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )


class SiteOverride(Base):
    __tablename__ = "site_overrides"

    id = Column(Integer, primary_key=True, autoincrement=True)
    url = Column(String, nullable=False, unique=True, index=True)
    override_threat = Column(Text, nullable=True)
    is_up = Column(Boolean, nullable=True)
    is_bot_defender = Column(Boolean, nullable=True)
    updated_by_user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    updated_at = Column(
        DateTime,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    timestamp = Column(DateTime, default=lambda: datetime.now(timezone.utc), index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    user_email = Column(String, nullable=True)
    action = Column(String, nullable=False, index=True)
    target = Column(String, nullable=True)
    details = Column(Text, nullable=True)


class SiteSnapshot(Base):
    __tablename__ = "site_snapshots"

    site_id = Column(
        Integer,
        ForeignKey("monitored_sites.id", ondelete="CASCADE"),
        primary_key=True,
    )
    content_type = Column(String, nullable=False)
    image_bytes = Column(LargeBinary, nullable=False)
    captured_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


# ---------------------------------------------------------------------------
# Engine — PostgreSQL in production, SQLite for local dev/tests
# ---------------------------------------------------------------------------

def _create_engine_with_fallback():
    """
    Try to connect to the configured DATABASE_URL.
    In production (non-SQLite URL) a failure is fatal.
    For local dev/testing, fall back to SQLite so tests can run offline.
    """
    url = config.DATABASE_URL
    is_sqlite = url.startswith("sqlite")

    try:
        engine = create_engine(url)
        # Lightweight connectivity check
        with engine.connect():
            pass
        return engine
    except Exception as exc:
        if is_sqlite:
            raise  # SQLite errors are always real
        # PostgreSQL not reachable — only allow fallback when explicitly in dev mode
        if os.getenv("ALLOW_SQLITE_FALLBACK", "0").lower() in ("1", "true", "yes"):
            import warnings
            warnings.warn(
                f"PostgreSQL connection failed ({exc}). "
                "Falling back to SQLite (ALLOW_SQLITE_FALLBACK=1).",
                RuntimeWarning,
                stacklevel=2,
            )
            os.makedirs("data", exist_ok=True)
            return create_engine("sqlite:///data/monitor.db")
        raise RuntimeError(
            f"Database connection failed and ALLOW_SQLITE_FALLBACK is not set: {exc}"
        ) from exc


_engine = _create_engine_with_fallback()
# create_all is safe for SQLite (dev/test); in Postgres, Alembic owns the schema.
# Alembic sets SKIP_DB_CREATE_ALL=1 so import-time table creation never collides
# with migrations.
if (
    str(_engine.url).startswith("sqlite")
    and os.getenv("SKIP_DB_CREATE_ALL", "0").lower() not in ("1", "true", "yes")
):
    Base.metadata.create_all(_engine)

Session = sessionmaker(bind=_engine)

# SQLite does not handle concurrent writers well; serialize assessment writes.
_assessment_write_lock = threading.Lock()


# ---------------------------------------------------------------------------
# Utilities
# ---------------------------------------------------------------------------

def _enum_value(value, default=None):
    if value is None:
        return default
    return getattr(value, "value", value)


def _finding_to_dict(finding) -> dict:
    if isinstance(finding, dict):
        data = finding
    else:
        data = finding.model_dump() if hasattr(finding, "model_dump") else vars(finding)
    return {
        "category": data.get("category", "general"),
        "severity": _enum_value(data.get("severity"), "info"),
        "description": data.get("description", ""),
        "affected_component": data.get("affected_component", ""),
        "evidence": data.get("evidence"),
        "remediation": data.get("remediation"),
        "provider": data.get("provider", "unknown"),
    }


def _assessment_to_dict(run: AssessmentRun) -> dict:
    categories = {}
    if run.categories_json:
        try:
            categories = json.loads(run.categories_json)
        except (TypeError, ValueError):
            categories = {}
    return {
        "id": run.id,
        "site_id": run.site_id,
        "site_name": run.site_name,
        "url": run.url,
        "domain": run.domain,
        "timestamp": run.timestamp.isoformat() if run.timestamp else None,
        "overall_score": run.overall_score,
        "overall_status": run.overall_status,
        "availability_score": run.availability_score,
        "performance_score": run.performance_score,
        "security_score": run.security_score,
        "dns_score": run.dns_score,
        "ssl_score": run.ssl_score,
        "malware_status": run.malware_status,
        "total_findings": run.total_findings,
        "categories": categories,
    }


# ---------------------------------------------------------------------------
# Users
# ---------------------------------------------------------------------------

def get_user_by_email(email: str) -> dict | None:
    session = Session()
    try:
        row = session.query(User).filter(User.email == email.lower().strip()).first()
        if not row:
            return None
        return _user_to_dict(row)
    finally:
        session.close()


def get_user_by_id(user_id: int) -> dict | None:
    session = Session()
    try:
        row = session.query(User).filter(User.id == user_id).first()
        if not row:
            return None
        return _user_to_dict(row)
    finally:
        session.close()


def _user_to_dict(row: User) -> dict:
    return {
        "id": row.id,
        "email": row.email,
        "name": row.name,
        "role": row.role,
        "is_active": row.is_active,
        "created_at": row.created_at.isoformat() if row.created_at else None,
    }


def get_user_password_hash(user_id: int) -> str | None:
    """Return the stored password hash of a user, or None."""
    session = Session()
    try:
        row = session.query(User.password_hash).filter(User.id == user_id).first()
        return row[0] if row else None
    finally:
        session.close()


def get_user_auth_by_email(email: str) -> dict | None:
    """Return id, active flag and password_hash for email/password login."""
    session = Session()
    try:
        row = session.query(User).filter(User.email == email.lower().strip()).first()
        if not row:
            return None
        return {
            "id": row.id,
            "email": row.email,
            "is_active": row.is_active,
            "password_hash": row.password_hash,
        }
    finally:
        session.close()


def create_or_update_user(email: str, name: str | None = None, role: str = "member") -> dict:
    """
    Upsert a user record.  Called after a successful Google sign-in for a
    pre-approved email.  If the user already exists their name is refreshed
    but role and is_active are left unchanged.
    """
    session = Session()
    try:
        email = email.lower().strip()
        row = session.query(User).filter(User.email == email).first()
        if row is None:
            row = User(email=email, name=name, role=role, is_active=True)
            session.add(row)
        else:
            if name:
                row.name = name
            row.updated_at = datetime.now(timezone.utc)
        session.commit()
        session.refresh(row)
        return _user_to_dict(row)
    finally:
        session.close()


def seed_admin_if_missing() -> None:
    """Ensure the admin from ADMIN_EMAIL exists and uses ADMIN_PASSWORD."""
    if not config.ADMIN_EMAIL:
        return
    import auth

    email = config.ADMIN_EMAIL.lower().strip()
    password = config.ADMIN_PASSWORD or ""
    session = Session()
    try:
        row = session.query(User).filter(User.email == email).first()
        changed = False
        if row is None:
            row = User(
                email=email,
                name="Admin",
                role="admin",
                is_active=True,
            )
            session.add(row)
            changed = True
        if password and not auth.verify_password(password, row.password_hash):
            row.password_hash = auth.hash_password(password)
            changed = True
        if changed:
            session.commit()
    finally:
        session.close()


def admin_exists() -> bool:
    session = Session()
    try:
        return session.query(User).filter(User.role == "admin").count() > 0
    finally:
        session.close()


def list_users_with_gmail_status() -> list[dict]:
    """Return all users annotated with their Gmail token health."""
    session = Session()
    try:
        users = session.query(User).order_by(User.id).all()
        tokens_by_uid = {
            t.user_id: t
            for t in session.query(OAuthToken).all()
            if t.user_id is not None
        }
        result = []
        for u in users:
            tok = tokens_by_uid.get(u.id)
            has_refresh = bool(tok and tok.refresh_token_enc)
            gmail_granted = bool(tok and tok.gmail_granted)
            gmail_working = bool(u.is_active and gmail_granted and has_refresh)
            info = _user_to_dict(u)
            info["updated_at"] = u.updated_at.isoformat() if u.updated_at else None
            info["gmail_granted"] = gmail_granted
            info["has_refresh_token"] = has_refresh
            info["gmail_working"] = gmail_working
            info["has_password"] = bool(u.password_hash)
            result.append(info)
        return result
    finally:
        session.close()


def add_user(
    email: str,
    name: str | None = None,
    role: str = "member",
    password: str | None = None,
) -> dict:
    """Create a new pre-approved user. Raises ValueError on invalid input or duplicate."""
    clean_email = (email or "").lower().strip()
    if not clean_email or "@" not in clean_email:
        raise ValueError("A valid email address is required.")
    clean_role = (role or "member").strip().lower()
    if clean_role not in ("admin", "member"):
        raise ValueError("Role must be 'admin' or 'member'.")
    password_hash = None
    if password:
        if len(password) < 8:
            raise ValueError("Password must be at least 8 characters.")
        import auth
        password_hash = auth.hash_password(password)

    session = Session()
    try:
        existing = session.query(User).filter(User.email == clean_email).first()
        if existing:
            raise ValueError(f"User '{clean_email}' already exists.")
        row = User(
            email=clean_email,
            name=(name or "").strip() or None,
            role=clean_role,
            is_active=True,
            password_hash=password_hash,
        )
        session.add(row)
        session.commit()
        session.refresh(row)
        return _user_to_dict(row)
    finally:
        session.close()


def update_user_account(
    user_id: int,
    role: str | None = None,
    is_active: bool | None = None,
    name: str | None = None,
    password: str | None = None,
) -> dict:
    """
    Update a user's role, active state, name, and/or password.
    Refuses to deactivate or demote the last active admin.
    """
    if role is not None:
        role = role.strip().lower()
        if role not in ("admin", "member"):
            raise ValueError("Role must be 'admin' or 'member'.")
    password_hash = None
    if password is not None:
        if len(password) < 8:
            raise ValueError("Password must be at least 8 characters.")
        import auth
        password_hash = auth.hash_password(password)

    session = Session()
    try:
        row = session.query(User).filter(User.id == user_id).first()
        if not row:
            raise LookupError("User not found.")

        was_active_admin = row.role == "admin" and bool(row.is_active)
        new_role = role if role is not None else row.role
        new_active = bool(is_active) if is_active is not None else bool(row.is_active)
        will_lose_active_admin = was_active_admin and (
            new_role != "admin" or not new_active
        )

        if will_lose_active_admin:
            active_admins = (
                session.query(User)
                .filter(User.role == "admin", User.is_active == True)
                .count()
            )
            if active_admins <= 1:
                raise ValueError("Cannot deactivate or demote the last active admin.")

        row.role = new_role
        row.is_active = new_active
        if name is not None:
            row.name = name.strip() or None
        if password_hash is not None:
            row.password_hash = password_hash
        row.updated_at = datetime.now(timezone.utc)
        session.commit()
        session.refresh(row)
        return _user_to_dict(row)
    finally:
        session.close()


# ---------------------------------------------------------------------------
# App settings & scheduled sender
# ---------------------------------------------------------------------------

SENDER_SETTING_KEY = "scheduled_sender_user_id"


def get_setting(key: str) -> str | None:
    session = Session()
    try:
        row = session.query(AppSetting).filter(AppSetting.key == key).first()
        return row.value if row else None
    finally:
        session.close()


def set_setting(key: str, value: str | None, updated_by_user_id: int | None = None) -> None:
    session = Session()
    try:
        row = session.query(AppSetting).filter(AppSetting.key == key).first()
        if not row:
            row = AppSetting(key=key)
            session.add(row)
        row.value = value
        row.updated_by_user_id = updated_by_user_id
        row.updated_at = datetime.now(timezone.utc)
        session.commit()
    finally:
        session.close()


def get_configured_sender_user_id() -> int | None:
    raw = get_setting(SENDER_SETTING_KEY)
    if raw is None or raw == "":
        return None
    try:
        return int(raw)
    except (TypeError, ValueError):
        return None


def set_configured_sender_user_id(
    user_id: int | None, updated_by_user_id: int | None = None
) -> dict | None:
    """
    Set the scheduled report sender user ID.
    Only active users with working Gmail permission may be selected.
    """
    if user_id is None:
        set_setting(SENDER_SETTING_KEY, None, updated_by_user_id=updated_by_user_id)
        return None

    users = list_users_with_gmail_status()
    target = next((u for u in users if u["id"] == int(user_id)), None)
    if not target:
        raise ValueError("Selected user does not exist.")
    if not target["is_active"]:
        raise ValueError("Selected user is deactivated.")
    if not target["gmail_working"]:
        raise ValueError(
            "Selected user does not have working Gmail permission. "
            "Have them sign in with Google and grant Gmail send access first."
        )

    set_setting(SENDER_SETTING_KEY, str(target["id"]), updated_by_user_id=updated_by_user_id)
    return target


def get_sender_status() -> dict:
    """Return configured sender info, any warning message, and eligible users."""
    users = list_users_with_gmail_status()
    eligible = [u for u in users if u["gmail_working"]]
    sender_id = get_configured_sender_user_id()

    if sender_id is None:
        return {
            "sender_user_id": None,
            "sender": None,
            "warning": "No scheduled report sender is selected. Scheduled reports will fall back to SMTP if configured.",
            "eligible_users": eligible,
        }

    sender = next((u for u in users if u["id"] == sender_id), None)
    if not sender or not sender["is_active"]:
        warning = (
            "The selected scheduled report sender is deactivated or missing. "
            "Choose another sender or reconnect."
        )
    elif not sender["gmail_working"]:
        warning = (
            f"The selected sender ({sender['email']}) no longer has working Gmail permission. "
            "Reconnect Google or choose another sender."
        )
    else:
        warning = None

    return {
        "sender_user_id": sender_id,
        "sender": sender,
        "warning": warning,
        "eligible_users": eligible,
    }


def get_sender_user_and_token() -> tuple[dict | None, dict | None]:
    """
    Resolve (user_dict, token_dict) for scheduled email sending.
    If a sender user ID is configured in app_settings, strictly use that user
    (do not silently fall back to another user if their token broke).
    If unset, fall back to the first active admin.
    """
    configured_id = get_configured_sender_user_id()
    if configured_id is not None:
        user = get_user_by_id(configured_id)
        if not user or not user.get("is_active"):
            return None, None
        return user, get_oauth_tokens(user["id"])

    session = Session()
    try:
        admin = (
            session.query(User)
            .filter(User.role == "admin", User.is_active == True)
            .order_by(User.id)
            .first()
        )
        if not admin:
            return None, None
        user_dict = _user_to_dict(admin)
    finally:
        session.close()

    return user_dict, get_oauth_tokens(user_dict["id"])


# ---------------------------------------------------------------------------
# Site overrides (persisted in DB)
# ---------------------------------------------------------------------------

def get_all_overrides() -> dict[str, dict]:
    """Return mapping of url -> override dict."""
    session = Session()
    try:
        rows = session.query(SiteOverride).all()
        return {
            r.url: {
                "override_threat": r.override_threat,
                "is_up": r.is_up,
                "is_bot_defender": r.is_bot_defender,
                "updated_by_user_id": r.updated_by_user_id,
                "updated_at": r.updated_at.isoformat() if r.updated_at else None,
            }
            for r in rows
        }
    finally:
        session.close()


def set_site_override(
    url: str,
    override_threat: str | None = None,
    is_up: bool | None = None,
    is_bot_defender: bool | None = None,
    updated_by_user_id: int | None = None,
) -> dict:
    """Upsert a persistent override for a site URL."""
    session = Session()
    try:
        row = session.query(SiteOverride).filter(SiteOverride.url == url).first()
        if not row:
            row = SiteOverride(url=url)
            session.add(row)
        row.override_threat = override_threat
        row.is_up = is_up
        row.is_bot_defender = is_bot_defender
        row.updated_by_user_id = updated_by_user_id
        row.updated_at = datetime.now(timezone.utc)
        session.commit()
        session.refresh(row)
        return {
            "url": row.url,
            "override_threat": row.override_threat,
            "is_up": row.is_up,
            "is_bot_defender": row.is_bot_defender,
            "updated_by_user_id": row.updated_by_user_id,
            "updated_at": row.updated_at.isoformat() if row.updated_at else None,
        }
    finally:
        session.close()


def delete_site_override(url: str) -> bool:
    session = Session()
    try:
        row = session.query(SiteOverride).filter(SiteOverride.url == url).first()
        if row:
            session.delete(row)
            session.commit()
            return True
        return False
    finally:
        session.close()


# ---------------------------------------------------------------------------
# Site snapshots (PageSpeed / Lighthouse screenshots stored in DB)
# ---------------------------------------------------------------------------

_ALLOWED_SNAPSHOT_TYPES = {
    "image/jpeg": "image/jpeg",
    "image/jpg": "image/jpeg",
    "image/png": "image/png",
    "image/webp": "image/webp",
}
_MAX_SNAPSHOT_BYTES = 2 * 1024 * 1024  # 2 MB cap


def save_site_snapshot(site_id: int, data_url: str) -> bool:
    """Decode and persist a PageSpeed data:image/... screenshot for site_id."""
    import base64

    if not site_id or not data_url or not isinstance(data_url, str):
        return False
    if not data_url.startswith("data:") or ";base64," not in data_url:
        return False

    header, b64_payload = data_url.split(";base64,", 1)
    mime_raw = header[5:].strip().lower()
    content_type = _ALLOWED_SNAPSHOT_TYPES.get(mime_raw)
    if not content_type:
        return False

    try:
        image_bytes = base64.b64decode(b64_payload, validate=True)
    except Exception:
        return False
    if not image_bytes or len(image_bytes) > _MAX_SNAPSHOT_BYTES:
        return False

    session = Session()
    try:
        row = session.query(SiteSnapshot).filter(SiteSnapshot.site_id == int(site_id)).first()
        if not row:
            row = SiteSnapshot(site_id=int(site_id))
            session.add(row)
        row.content_type = content_type
        row.image_bytes = image_bytes
        row.captured_at = datetime.now(timezone.utc)
        session.commit()
        return True
    finally:
        session.close()


def get_site_snapshot(site_id: int) -> tuple[bytes, str, datetime | None] | None:
    session = Session()
    try:
        row = session.query(SiteSnapshot).filter(SiteSnapshot.site_id == int(site_id)).first()
        if not row:
            return None
        return row.image_bytes, row.content_type, row.captured_at
    finally:
        session.close()


def get_snapshot_timestamps() -> dict[int, str]:
    """Return {site_id: captured_at_iso} without loading image blobs."""
    session = Session()
    try:
        rows = session.query(SiteSnapshot.site_id, SiteSnapshot.captured_at).all()
        return {
            sid: (ts.isoformat() if ts else "")
            for sid, ts in rows
        }
    finally:
        session.close()


# ---------------------------------------------------------------------------
# Audit log
# ---------------------------------------------------------------------------

def log_audit_event(
    action: str,
    user: dict | None = None,
    target: str | None = None,
    details: str | None = None,
) -> None:
    """Record who performed an action and when."""
    session = Session()
    try:
        session.add(
            AuditLog(
                user_id=user.get("id") if user else None,
                user_email=user.get("email") if user else "system",
                action=action,
                target=target,
                details=details,
            )
        )
        session.commit()
    finally:
        session.close()


def get_audit_logs(limit: int = 50) -> list[dict]:
    session = Session()
    try:
        rows = (
            session.query(AuditLog)
            .order_by(AuditLog.timestamp.desc(), AuditLog.id.desc())
            .limit(max(1, min(int(limit), 500)))
            .all()
        )
        return [
            {
                "id": r.id,
                "timestamp": r.timestamp.isoformat() if r.timestamp else None,
                "user_id": r.user_id,
                "user_email": r.user_email,
                "action": r.action,
                "target": r.target,
                "details": r.details,
            }
            for r in rows
        ]
    finally:
        session.close()


# ---------------------------------------------------------------------------
# OAuth tokens (per-user, encrypted)
# ---------------------------------------------------------------------------

def save_oauth_tokens(
    user_id: int,
    access_token: str | None,
    refresh_token_plaintext: str | None,
    expires_in: int | None = None,
    scopes: str | None = None,
    gmail_granted: bool = True,
) -> None:
    """
    Persist OAuth tokens for a user.
    The refresh token is encrypted before storage; the plaintext is never saved.
    """
    from auth import encrypt_token  # import here to avoid circular at module load

    session = Session()
    try:
        token = session.query(OAuthToken).filter(OAuthToken.user_id == user_id).first()
        if not token:
            token = OAuthToken(user_id=user_id)
            session.add(token)

        if access_token:
            token.access_token = access_token
        if refresh_token_plaintext:
            token.refresh_token_enc = encrypt_token(refresh_token_plaintext)
        if expires_in:
            token.expires_at = datetime.now(timezone.utc) + timedelta(seconds=expires_in)
        if scopes:
            token.scopes = scopes
        token.gmail_granted = gmail_granted
        token.updated_at = datetime.now(timezone.utc)
        session.commit()
    finally:
        session.close()


def get_oauth_tokens(user_id: int) -> dict | None:
    """
    Retrieve OAuth token record for a user.
    Returns the refresh token in *plaintext* (decrypted here, never stored plain).
    """
    from auth import decrypt_token

    session = Session()
    try:
        token = session.query(OAuthToken).filter(OAuthToken.user_id == user_id).first()
        if not token:
            return None

        refresh_plaintext = None
        if token.refresh_token_enc:
            try:
                refresh_plaintext = decrypt_token(token.refresh_token_enc)
            except Exception:
                refresh_plaintext = None  # token was tampered or key changed

        return {
            "access_token": token.access_token,
            "refresh_token": refresh_plaintext,
            "expires_at": token.expires_at,
            "scopes": token.scopes,
            "gmail_granted": token.gmail_granted,
            "updated_at": token.updated_at,
        }
    finally:
        session.close()


def update_access_token(user_id: int, access_token: str, expires_in: int) -> None:
    """Update only the access token after a refresh, without touching the refresh token."""
    session = Session()
    try:
        token = session.query(OAuthToken).filter(OAuthToken.user_id == user_id).first()
        if token:
            token.access_token = access_token
            token.expires_at = datetime.now(timezone.utc) + timedelta(seconds=expires_in)
            token.updated_at = datetime.now(timezone.utc)
            session.commit()
    finally:
        session.close()


def revoke_oauth_tokens(user_id: int) -> None:
    """Clear all tokens for a user (e.g. when Gmail permission is revoked)."""
    session = Session()
    try:
        token = session.query(OAuthToken).filter(OAuthToken.user_id == user_id).first()
        if token:
            token.access_token = None
            token.refresh_token_enc = None
            token.gmail_granted = False
            token.updated_at = datetime.now(timezone.utc)
            session.commit()
    finally:
        session.close()


def get_sender_token() -> dict | None:
    """
    Return the token dict for the designated scheduled-report sender.
    Reads scheduled_sender_user_id from app_settings; if unset, falls back
    to the first active admin.
    """
    _user, token = get_sender_user_and_token()
    return token


# ---------------------------------------------------------------------------
# Sites
# ---------------------------------------------------------------------------

def get_all_sites() -> list[dict]:
    session = Session()
    try:
        rows = session.query(MonitoredSite).order_by(MonitoredSite.id).all()
        if not rows:
            for s in config.SITES:
                session.add(MonitoredSite(name=s["name"], url=s["url"], domain=s["domain"]))
            session.commit()
            rows = session.query(MonitoredSite).order_by(MonitoredSite.id).all()
        return [{"id": r.id, "name": r.name, "url": r.url, "domain": r.domain} for r in rows]
    finally:
        session.close()


def add_site(name: str, url: str, domain: str | None = None) -> dict:
    session = Session()
    try:
        url_clean = url.strip()
        if not url_clean.startswith("http://") and not url_clean.startswith("https://"):
            url_clean = f"https://{url_clean}"

        if not domain or not domain.strip():
            parsed = urlparse(url_clean)
            domain = parsed.hostname or url_clean
            if domain.startswith("www."):
                domain = domain[4:]
        else:
            domain = domain.strip()

        existing = session.query(MonitoredSite).filter(MonitoredSite.url == url_clean).first()
        if existing:
            raise ValueError(f"Website '{url_clean}' is already registered.")

        site = MonitoredSite(name=name.strip(), url=url_clean, domain=domain)
        session.add(site)
        session.commit()
        return {"id": site.id, "name": site.name, "url": site.url, "domain": site.domain}
    finally:
        session.close()


def delete_site(site_id: int) -> bool:
    session = Session()
    try:
        site = session.query(MonitoredSite).filter(MonitoredSite.id == site_id).first()
        if site:
            session.delete(site)
            session.commit()
            return True
        return False
    finally:
        session.close()


# ---------------------------------------------------------------------------
# Check results
# ---------------------------------------------------------------------------

def _resolve_site_id(session, site_id=None, url: str | None = None, site_name: str | None = None) -> int | None:
    if site_id is not None:
        return int(site_id)
    if url:
        row = session.query(MonitoredSite.id).filter(MonitoredSite.url == url).first()
        if row:
            return row[0]
    if site_name:
        row = session.query(MonitoredSite.id).filter(MonitoredSite.name == site_name).first()
        if row:
            return row[0]
    return None


def save_results(results: list[dict]) -> None:
    session = Session()
    try:
        for r in results:
            resolved_id = _resolve_site_id(
                session,
                site_id=r.get("site_id"),
                url=r.get("url"),
                site_name=r.get("site_name"),
            )
            session.add(CheckResult(
                site_id=resolved_id,
                site_name=r["site_name"],
                url=r["url"],
                is_up=r["is_up"],
                http_status=r.get("http_status"),
                response_time_ms=r.get("response_time_ms"),
                is_slow=r.get("is_slow", False),
                error_message=r.get("error_message"),
                ssl_expiry=r.get("ssl_expiry"),
                ssl_error=r.get("ssl_error"),
                domain_expiry=r.get("domain_expiry"),
                domain_error=r.get("domain_error"),
            ))
        session.commit()
    finally:
        session.close()


def get_results_since(since: datetime) -> list[CheckResult]:
    session = Session()
    try:
        return (
            session.query(CheckResult)
            .filter(CheckResult.timestamp >= since)
            .order_by(CheckResult.site_name, CheckResult.timestamp)
            .all()
        )
    finally:
        session.close()


def get_today_results() -> list[CheckResult]:
    start = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
    return get_results_since(start)


def get_week_results() -> list[CheckResult]:
    return get_results_since(datetime.now(timezone.utc) - timedelta(days=7))


# ---------------------------------------------------------------------------
# Report history
# ---------------------------------------------------------------------------

def save_report_history(report_type: str, recipient: str, pdf_path: str, status: str = "SENT") -> None:
    session = Session()
    try:
        pdf_bytes = None
        if pdf_path and os.path.exists(pdf_path):
            with open(pdf_path, "rb") as f:
                pdf_bytes = f.read()
        session.add(ReportHistory(
            report_type=report_type,
            recipient=recipient,
            pdf_path=pdf_path,
            pdf_bytes=pdf_bytes,
            status=status,
        ))
        session.commit()
    finally:
        session.close()


def get_recent_reports(limit: int = 20) -> list[dict]:
    session = Session()
    try:
        records = (
            session.query(ReportHistory)
            .order_by(ReportHistory.timestamp.desc())
            .limit(limit)
            .all()
        )
        return [
            {
                "id": r.id,
                "timestamp": r.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC") if r.timestamp else "",
                "report_type": r.report_type,
                "recipient": r.recipient,
                "pdf_path": r.pdf_path,
                "status": r.status,
                "size_bytes": len(r.pdf_bytes) if r.pdf_bytes else 0,
            }
            for r in records
        ]
    finally:
        session.close()


# ---------------------------------------------------------------------------
# Assessment persistence (unchanged logic, kept here for completeness)
# ---------------------------------------------------------------------------

def _json_safe(value):
    if isinstance(value, Enum):
        return value.value
    if hasattr(value, "model_dump"):
        return _json_safe(value.model_dump())
    if isinstance(value, dict):
        return {str(key): _json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_json_safe(item) for item in value]
    if isinstance(value, datetime):
        return value.isoformat()
    return value


def _serialize_categories(categories: dict) -> dict:
    serializable = {}
    for key, value in (categories or {}).items():
        if hasattr(value, "model_dump"):
            value = value.model_dump()
        serializable[key] = _json_safe(value)
    return serializable


def _combined_security_score(category_scores: dict) -> float | None:
    if category_scores.get("security") is not None:
        return category_scores.get("security")
    http_score = category_scores.get("http_security")
    vuln_score = category_scores.get("vulnerability")
    if http_score is not None and vuln_score is not None:
        return round((float(http_score) * 0.6) + (float(vuln_score) * 0.4), 1)
    return http_score if http_score is not None else vuln_score


def save_assessment_report(report_data: dict) -> int:
    category_scores = report_data.get("category_scores", {}) or {}
    category_statuses = report_data.get("category_statuses", {}) or {}
    categories = _serialize_categories(report_data.get("categories", {}) or {})
    findings = [_finding_to_dict(f) for f in (report_data.get("findings", []) or [])]

    # Extract PageSpeed screenshot before serializing categories_json so we
    # store the image in site_snapshots instead of bloating assessment_runs.
    screenshot_data_url = None
    perf_cat = categories.get("performance")
    if isinstance(perf_cat, dict):
        perf_meta = perf_cat.get("raw_metadata")
        if isinstance(perf_meta, dict) and perf_meta.get("screenshot_data_url"):
            screenshot_data_url = perf_meta.pop("screenshot_data_url")

    with _assessment_write_lock:
        session = Session()
        try:
            resolved_site_id = _resolve_site_id(
                session,
                site_id=report_data.get("site_id"),
                url=report_data.get("url"),
                site_name=report_data.get("site_name"),
            )
            run = AssessmentRun(
                site_id=resolved_site_id,
                site_name=report_data["site_name"],
                url=report_data["url"],
                domain=report_data["domain"],
                overall_score=report_data.get("overall_score"),
                overall_status=_enum_value(report_data.get("overall_status"), "unknown"),
                availability_score=category_scores.get("availability"),
                performance_score=category_scores.get("performance"),
                security_score=_combined_security_score(category_scores),
                dns_score=category_scores.get("dns"),
                ssl_score=category_scores.get("ssl_tls"),
                malware_status=_enum_value(category_statuses.get("malware_reputation"), "unknown"),
                categories_json=json.dumps(categories),
                total_findings=report_data.get("total_findings", len(findings)),
            )
            session.add(run)
            session.flush()

            for f in findings:
                session.add(AssessmentFindingRecord(
                    site_id=resolved_site_id,
                    run_id=run.id,
                    site_name=report_data["site_name"],
                    category=f["category"],
                    severity=f["severity"],
                    description=f["description"],
                    affected_component=f["affected_component"],
                    evidence=str(f["evidence"]) if f["evidence"] is not None else None,
                    remediation=str(f["remediation"]) if f["remediation"] is not None else None,
                    provider=f["provider"],
                ))

            session.commit()
            run_id = run.id
        finally:
            session.close()

    if screenshot_data_url and resolved_site_id is not None:
        save_site_snapshot(resolved_site_id, screenshot_data_url)

    return run_id


def _findings_for_run(session, run_id: int) -> list[dict]:
    findings = (
        session.query(AssessmentFindingRecord)
        .filter(AssessmentFindingRecord.run_id == run_id)
        .order_by(AssessmentFindingRecord.id)
        .all()
    )
    return [
        {
            "category": f.category,
            "severity": f.severity,
            "description": f.description,
            "affected_component": f.affected_component,
            "evidence": f.evidence,
            "remediation": f.remediation,
            "provider": f.provider,
        }
        for f in findings
    ]


def get_latest_assessments(include_findings: bool = True) -> list[dict]:
    session = Session()
    try:
        rows = (
            session.query(AssessmentRun)
            .order_by(AssessmentRun.timestamp.desc(), AssessmentRun.id.desc())
            .all()
        )
        seen_keys: set = set()
        results = []
        for latest in rows:
            # Prefer linking by site_id; fall back to site_name for legacy rows.
            key = ("id", latest.site_id) if latest.site_id is not None else ("name", latest.site_name)
            if key in seen_keys:
                continue
            seen_keys.add(key)
            data = _assessment_to_dict(latest)
            data["findings"] = _findings_for_run(session, latest.id) if include_findings else []
            results.append(data)
        results.sort(
            key=lambda item: (item.get("overall_score") is None, (item.get("site_name") or "").lower())
        )
        return results
    finally:
        session.close()


def get_latest_assessment_for_site_id(site_id: int) -> dict | None:
    session = Session()
    try:
        latest = (
            session.query(AssessmentRun)
            .filter(AssessmentRun.site_id == site_id)
            .order_by(AssessmentRun.timestamp.desc(), AssessmentRun.id.desc())
            .first()
        )
        if not latest:
            return None
        data = _assessment_to_dict(latest)
        data["findings"] = _findings_for_run(session, latest.id)
        return data
    finally:
        session.close()


def get_assessment_history_by_site_id(site_id: int, limit: int = 30) -> list[dict]:
    session = Session()
    try:
        runs = (
            session.query(AssessmentRun)
            .filter(AssessmentRun.site_id == site_id)
            .order_by(AssessmentRun.timestamp.desc(), AssessmentRun.id.desc())
            .limit(max(1, int(limit)))
            .all()
        )
        return [_assessment_to_dict(run) for run in runs]
    finally:
        session.close()


def get_latest_assessment_for_site(site_name: str) -> dict | None:
    session = Session()
    try:
        latest = (
            session.query(AssessmentRun)
            .filter(AssessmentRun.site_name == site_name)
            .order_by(AssessmentRun.timestamp.desc(), AssessmentRun.id.desc())
            .first()
        )
        if not latest:
            return None
        data = _assessment_to_dict(latest)
        data["findings"] = _findings_for_run(session, latest.id)
        return data
    finally:
        session.close()


def get_assessment_history(site_name: str, limit: int = 30) -> list[dict]:
    session = Session()
    try:
        runs = (
            session.query(AssessmentRun)
            .filter(AssessmentRun.site_name == site_name)
            .order_by(AssessmentRun.timestamp.desc(), AssessmentRun.id.desc())
            .limit(max(1, int(limit)))
            .all()
        )
        return [_assessment_to_dict(run) for run in runs]
    finally:
        session.close()
