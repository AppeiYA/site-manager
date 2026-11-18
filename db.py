"""
db.py
-----
Storage layer using PostgreSQL (or SQLite as fallback).
Every check run is stored as a row in `check_results` so the weekly
report can be built by querying the last 7 days of history.
Generated PDF reports and sent history are stored in `report_history`.
"""

import os
import json
import threading
from enum import Enum
from datetime import datetime, timedelta, timezone

from urllib.parse import urlparse
from sqlalchemy import (
    create_engine, Column, Integer, String, Float, Boolean, DateTime, LargeBinary, Text
)
from sqlalchemy.orm import declarative_base, sessionmaker

import config

Base = declarative_base()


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
    report_type = Column(String)  # "Daily" or "Weekly"
    recipient = Column(String)
    pdf_path = Column(String)
    pdf_bytes = Column(LargeBinary, nullable=True)
    status = Column(String)  # "SENT", "CANCELLED", etc.


class OAuthToken(Base):
    __tablename__ = "oauth_tokens"

    id = Column(Integer, primary_key=True, autoincrement=True)
    access_token = Column(String, nullable=True)
    refresh_token = Column(String, nullable=True)
    expires_at = Column(DateTime, nullable=True)
    user_email = Column(String, nullable=True)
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


try:
    _engine = create_engine(config.DATABASE_URL)
    Base.metadata.create_all(_engine)
except Exception:
    # Fallback to local SQLite if PostgreSQL connection fails
    os.makedirs("data", exist_ok=True)
    _engine = create_engine("sqlite:///data/monitor.db")
    Base.metadata.create_all(_engine)

Session = sessionmaker(bind=_engine)

# SQLite does not handle concurrent writers gracefully. Assessment runs execute
# in a thread pool, so serialize the relatively small persistence transaction.
_assessment_write_lock = threading.Lock()


def _enum_value(value, default=None):
    """Return the raw value for Enum members, or the value itself."""
    if value is None:
        return default
    return getattr(value, "value", value)


def _finding_to_dict(finding) -> dict:
    """Normalize a finding object or mapping for API/JSON output."""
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
    """Serialize an AssessmentRun row (without findings)."""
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


def get_all_sites() -> list[dict]:
    """Retrieve all monitored sites from DB (seeds with config defaults if empty)."""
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
    """Add a new website to DB with normalized URL & extracted domain."""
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
    """Remove a site from monitoring by ID."""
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



def save_oauth_tokens(access_token: str | None, refresh_token: str | None, expires_in: int | None = None, user_email: str | None = None) -> None:
    """Save or update single persistent OAuth token record in DB."""
    session = Session()
    try:
        token = session.query(OAuthToken).first()
        if not token:
            token = OAuthToken()
            session.add(token)

        if access_token:
            token.access_token = access_token
        if refresh_token:
            token.refresh_token = refresh_token
        if expires_in:
            token.expires_at = datetime.now(timezone.utc) + timedelta(seconds=expires_in)
        if user_email:
            token.user_email = user_email
            
        token.updated_at = datetime.now(timezone.utc)
        session.commit()
    finally:
        session.close()


def get_oauth_tokens() -> dict | None:
    """Retrieve existing OAuth tokens from DB."""
    session = Session()
    try:
        token = session.query(OAuthToken).first()
        if not token:
            return None
        return {
            "access_token": token.access_token,
            "refresh_token": token.refresh_token,
            "expires_at": token.expires_at,
            "user_email": token.user_email,
            "updated_at": token.updated_at
        }
    finally:
        session.close()


def save_results(results: list[dict]) -> None:
    """Persist one run's worth of check results."""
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


def save_report_history(report_type: str, recipient: str, pdf_path: str, status: str = "SENT") -> None:
    """Save record and raw PDF bytes to PostgreSQL."""
    session = Session()
    try:
        pdf_bytes = None
        if pdf_path and os.path.exists(pdf_path):
            with open(pdf_path, "rb") as f:
                pdf_bytes = f.read()

        record = ReportHistory(
            report_type=report_type,
            recipient=recipient,
            pdf_path=pdf_path,
            pdf_bytes=pdf_bytes,
            status=status
        )
        session.add(record)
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
    start_of_day = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
    return get_results_since(start_of_day)


def get_week_results() -> list[CheckResult]:
    return get_results_since(datetime.now(timezone.utc) - timedelta(days=7))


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
                "size_bytes": len(r.pdf_bytes) if r.pdf_bytes else 0
            }
            for r in records
        ]
    finally:
        session.close()


def _json_safe(value):
    """Recursively convert Enums, datetimes, and model objects to JSON-safe values."""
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
    """Convert CategoryResult models (and nested models) into JSON-safe dicts."""
    serializable = {}
    for key, value in (categories or {}).items():
        if hasattr(value, "model_dump"):
            value = value.model_dump()
        serializable[key] = _json_safe(value)
    return serializable


def _combined_security_score(category_scores: dict) -> float | None:
    """Read the combined security score, falling back to the two sub-categories."""
    if category_scores.get("security") is not None:
        return category_scores.get("security")

    http_score = category_scores.get("http_security")
    vuln_score = category_scores.get("vulnerability")
    if http_score is not None and vuln_score is not None:
        return round((float(http_score) * 0.6) + (float(vuln_score) * 0.4), 1)
    return http_score if http_score is not None else vuln_score


def save_assessment_report(report_data: dict) -> int:
    """Save an overall assessment report and its findings to the database."""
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
                session.add(
                    AssessmentFindingRecord(
                        run_id=run.id,
                        site_name=report_data["site_name"],
                        category=f["category"],
                        severity=f["severity"],
                        description=f["description"],
                        affected_component=f["affected_component"],
                        evidence=str(f["evidence"]) if f["evidence"] is not None else None,
                        remediation=str(f["remediation"]) if f["remediation"] is not None else None,
                        provider=f["provider"],
                    )
                )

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
    """Retrieve the latest assessment run for every site that has been assessed."""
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
    """Retrieve the latest assessment run for a single site."""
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
    """Retrieve recent assessment snapshots for trend charts and history views."""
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
