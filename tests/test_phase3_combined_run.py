"""
tests/test_phase3_combined_run.py
---------------------------------
Tests for Phase 3:
  - One shared combined run (checks first, then assessments)
  - Overlap prevention (lock held across checks + background assessments)
  - Per-site progress tracking (check_status & assessment_status)
  - run_daily.py and scheduler delegate to runner.run_combined_monitor_job
  - CheckResult, AssessmentRun, and AssessmentFindingRecord link to site_id
  - Alembic migration 0004 adds and backfills site_id
"""

import os
import subprocess
import sys
import threading
import time
import uuid
from unittest.mock import patch

import sqlalchemy as sa
from fastapi.testclient import TestClient
from starlette.background import BackgroundTasks

import config
import db
import runner
from auth import create_session_token


REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _make_site(name: str, url: str, domain: str) -> dict:
    return db.add_site(name=name, url=url, domain=domain)


def _make_user(email: str, role: str = "member") -> dict:
    session = db.Session()
    try:
        row = session.query(db.User).filter(db.User.email == email).first()
        if row is None:
            row = db.User(email=email, name="Phase3 User", role=role, is_active=True)
            session.add(row)
            session.commit()
            session.refresh(row)
        return db._user_to_dict(row)
    finally:
        session.close()


def test_combined_run_executes_checks_before_assessments_and_tracks_status():
    order = []
    uid = uuid.uuid4().hex[:6]
    site = _make_site(f"P3 Site {uid}", f"https://p3-{uid}.example.com", f"p3-{uid}.example.com")

    def fake_checks(sites):
        order.append("checks")
        return [
            {
                "site_id": s["id"],
                "site_name": s["name"],
                "url": s["url"],
                "is_up": True,
                "response_time_ms": 50.0,
            }
            for s in sites
        ]

    def fake_assess(s):
        order.append(f"assess:{s['id']}")
        return {"site_id": s["id"], "site_name": s["name"]}

    with patch("runner.checks.run_all_checks", side_effect=fake_checks), \
         patch("runner.checks.assess_single_site", side_effect=fake_assess):
        outcome = runner.run_combined_monitor_job(
            sites=[site],
            triggered_by="unit_test",
            run_assessments_async=False,
            assessment_delay_seconds=0.0,
        )

    assert outcome["status"] == "completed"
    assert order == ["checks", f"assess:{site['id']}"]

    st = runner.get_run_status()
    assert st["is_running"] is False
    assert st["phase"] == "done"
    assert len(st["per_site_status"]) == 1
    assert st["per_site_status"][0]["site_id"] == site["id"]
    assert st["per_site_status"][0]["check_status"] == "done"
    assert st["per_site_status"][0]["assessment_status"] == "done"


def test_combined_run_prevents_overlapping_runs():
    uid = uuid.uuid4().hex[:6]
    site = _make_site(f"P3 Lock {uid}", f"https://p3lock-{uid}.example.com", f"p3lock-{uid}.example.com")

    assess_started = threading.Event()
    allow_finish = threading.Event()

    def fake_checks(sites):
        return [
            {"site_id": s["id"], "site_name": s["name"], "url": s["url"], "is_up": True}
            for s in sites
        ]

    def slow_assess(s):
        assess_started.set()
        allow_finish.wait(timeout=5)
        return {"site_id": s["id"], "site_name": s["name"]}

    with patch("runner.checks.run_all_checks", side_effect=fake_checks), \
         patch("runner.checks.assess_single_site", side_effect=slow_assess):
        first = runner.run_combined_monitor_job(
            sites=[site],
            triggered_by="first",
            run_assessments_async=True,
            assessment_delay_seconds=0.0,
        )
        assert first["status"] == "started"
        assert assess_started.wait(timeout=3)

        # Second call while background assessment is still running must return busy
        second = runner.run_combined_monitor_job(
            sites=[site],
            triggered_by="second",
            run_assessments_async=False,
            assessment_delay_seconds=0.0,
        )
        assert second["status"] == "busy"

        allow_finish.set()
        # Wait for lock release
        for _ in range(50):
            if not runner.is_run_active():
                break
            time.sleep(0.05)

    assert not runner.is_run_active()


def test_single_site_assessment_holds_shared_run_lock():
    from app import trigger_assessments

    site = {"id": 1, "name": "Single Site", "url": "https://single.example.com"}
    background_tasks = BackgroundTasks()
    with patch("app.db.get_all_sites", return_value=[site]), \
         patch("checks.assess_single_site", return_value={"site_name": site["name"]}):
        outcome = trigger_assessments(
            background_tasks=background_tasks,
            site_name=site["name"],
            user={"email": "admin@example.com"},
        )
        assert outcome["status"] == "started"
        assert runner.is_run_active()

        busy = trigger_assessments(
            background_tasks=BackgroundTasks(),
            site_name=site["name"],
            user={"email": "admin@example.com"},
        )
        assert busy["status"] == "busy"

        background_tasks.tasks[0].func()

    assert not runner.is_run_active()


def test_run_daily_uses_shared_combined_runner():
    import run_daily

    with patch("run_daily.runner.run_combined_monitor_job", return_value={"status": "completed", "results": [], "assessments": []}) as mock_run, \
         patch("run_daily.db.get_today_results", return_value=[]), \
         patch("run_daily.db.get_week_results", return_value=[]), \
         patch("run_daily.review_and_send"):
        run_daily.main()

    mock_run.assert_called_once()
    assert mock_run.call_args.kwargs.get("triggered_by") == "run_daily"


def test_results_and_assessments_link_to_site_id():
    uid = uuid.uuid4().hex[:6]
    site = _make_site(f"OrigName {uid}", f"https://siteid-{uid}.example.com", f"siteid-{uid}.example.com")

    db.save_results([
        {
            "site_id": site["id"],
            "site_name": site["name"],
            "url": site["url"],
            "is_up": True,
            "response_time_ms": 88.0,
        }
    ])

    run_id = db.save_assessment_report({
        "site_id": site["id"],
        "site_name": site["name"],
        "url": site["url"],
        "domain": site["domain"],
        "overall_score": 91.0,
        "overall_status": "healthy",
        "category_scores": {"availability": 100.0},
        "findings": [
            {
                "category": "dns",
                "severity": "low",
                "description": "Test finding",
                "affected_component": site["domain"],
                "provider": "test",
            }
        ],
    })
    assert run_id is not None

    session = db.Session()
    try:
        cr = session.query(db.CheckResult).filter(db.CheckResult.url == site["url"]).first()
        assert cr is not None and cr.site_id == site["id"]

        ar = session.query(db.AssessmentRun).filter(db.AssessmentRun.id == run_id).first()
        assert ar is not None and ar.site_id == site["id"]

        af = session.query(db.AssessmentFindingRecord).filter(db.AssessmentFindingRecord.run_id == run_id).first()
        assert af is not None and af.site_id == site["id"]
    finally:
        session.close()

    # Lookup by site_id works directly
    latest = db.get_latest_assessment_for_site_id(site["id"])
    assert latest is not None
    assert latest["site_id"] == site["id"]
    assert len(latest["findings"]) == 1

    hist = db.get_assessment_history_by_site_id(site["id"])
    assert len(hist) == 1


def test_run_status_endpoint_and_migration_0004(tmp_path):
    from app import app

    user = _make_user(f"p3_api_{uuid.uuid4().hex[:6]}@example.com")
    tc = TestClient(app)
    tc.cookies.set(config.SESSION_COOKIE_NAME, create_session_token(user["id"]))

    res = tc.get("/api/run/status")
    assert res.status_code == 200
    data = res.json()
    assert "is_running" in data and "phase" in data and "per_site_status" in data

    # Verify migration 0004 adds site_id on SQLite
    sqlite_path = tmp_path / "p3_mig.db"
    env = os.environ.copy()
    env["DATABASE_URL"] = f"sqlite:///{sqlite_path}"
    env["ADMIN_EMAIL"] = "admin@p3mig.example.com"
    env.pop("SKIP_DB_CREATE_ALL", None)
    proc = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr

    engine = sa.create_engine(f"sqlite:///{sqlite_path}")
    insp = sa.inspect(engine)
    for table in ("check_results", "assessment_runs", "assessment_findings"):
        cols = {c["name"] for c in insp.get_columns(table)}
        assert "site_id" in cols
    engine.dispose()
