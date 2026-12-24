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
if str(_engine.url).startswith("sqlite"):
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
    """Create the first admin user from ADMIN_EMAIL if no users exist yet."""
    if not config.ADMIN_EMAIL:
        return
    session = Session()
    try:
        count = session.query(User).count()
        if count == 0:
            session.add(User(
                email=config.ADMIN_EMAIL.lower().strip(),
                name="Admin",
                role="admin",
                is_active=True,
            ))
            session.commit()
    finally:
        session.close()


def admin_exists() -> bool:
    session = Session()
    try:
        return session.query(User).filter(User.role == "admin").count() > 0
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
    For Phase 1 that is the first active admin; Phase 2 will add a picker.
    """
    session = Session()
    try:
        admin = (
            session.query(User)
            .filter(User.role == "admin", User.is_active == True)
            .order_by(User.id)
            .first()
        )
        if not admin:
            return None
    finally:
        session.close()

    return get_oauth_tokens(admin.id)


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

def save_results(results: list[dict]) -> None:
    session = Session()
    try:
        for r in results:
            session.add(CheckResult(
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

    run = AssessmentRun(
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

    with _assessment_write_lock:
        session = Session()
        try:
            session.add(run)
            session.flush()

            for f in findings:
                session.add(AssessmentFindingRecord(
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
            return run.id
        finally:
            session.close()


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
        site_names = [
            row[0]
            for row in session.query(AssessmentRun.site_name).distinct().all()
            if row[0]
        ]
        results = []
        for site_name in site_names:
            latest = (
                session.query(AssessmentRun)
                .filter(AssessmentRun.site_name == site_name)
                .order_by(AssessmentRun.timestamp.desc(), AssessmentRun.id.desc())
                .first()
            )
            if not latest:
                continue
            data = _assessment_to_dict(latest)
            data["findings"] = _findings_for_run(session, latest.id) if include_findings else []
            results.append(data)
        results.sort(
            key=lambda item: (item.get("overall_score") is None, item.get("site_name", "").lower())
        )
        return results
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
