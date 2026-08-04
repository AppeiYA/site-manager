"""
db.py
-----
Storage layer using PostgreSQL (or SQLite as fallback).
Every check run is stored as a row in `check_results` so the weekly
report can be built by querying the last 7 days of history.
Generated PDF reports and sent history are stored in `report_history`.
"""

import os
from datetime import datetime, timedelta, timezone

from urllib.parse import urlparse
from sqlalchemy import (
    create_engine, Column, Integer, String, Float, Boolean, DateTime, LargeBinary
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


_engine = create_engine(config.DATABASE_URL)
Base.metadata.create_all(_engine)
Session = sessionmaker(bind=_engine)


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

