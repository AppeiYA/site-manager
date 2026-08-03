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

from sqlalchemy import (
    create_engine, Column, Integer, String, Float, Boolean, DateTime, LargeBinary
)
from sqlalchemy.orm import declarative_base, sessionmaker

import config

Base = declarative_base()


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


_engine = create_engine(config.DATABASE_URL)
Base.metadata.create_all(_engine)
Session = sessionmaker(bind=_engine)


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

