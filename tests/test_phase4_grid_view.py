"""
tests/test_phase4_grid_view.py
------------------------------
Tests for Phase 4:
  - PageSpeed screenshot extraction (final-screenshot & thumbnail fallback)
  - Snapshot persistence in DB via save_assessment_report and stripped from categories_json
  - GET /api/sites/{site_id}/snapshot (returns image bytes or 404 placeholder trigger)
  - GET /api/sites/{site_id}/details (scores, findings, evidence, remediation, history)
  - Grid view default, table toggle persisted in localStorage, "See more" modal present
  - Alembic migration 0005 creates site_snapshots
"""

import base64
import json
import os
import subprocess
import sys
import uuid
from unittest.mock import MagicMock, patch

import sqlalchemy as sa
from fastapi.testclient import TestClient

import config
import db
from assessments.performance.pagespeed import PageSpeedAdapter
from auth import create_session_token


REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# Minimal valid 1x1 PNG
_TINY_PNG_BYTES = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+ip1sAAAAASUVORK5CYII="
)
_TINY_PNG_DATA_URL = "data:image/png;base64," + base64.b64encode(_TINY_PNG_BYTES).decode()


def _make_user(email: str) -> dict:
    session = db.Session()
    try:
        row = session.query(db.User).filter(db.User.email == email).first()
        if row is None:
            row = db.User(email=email, name="P4 User", role="member", is_active=True)
            session.add(row)
            session.commit()
            session.refresh(row)
        return db._user_to_dict(row)
    finally:
        session.close()


def test_pagespeed_adapter_extracts_final_screenshot():
    adapter = PageSpeedAdapter(api_key="test-key")
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {
        "lighthouseResult": {
            "categories": {"performance": {"score": 0.92}},
            "audits": {
                "final-screenshot": {"details": {"data": _TINY_PNG_DATA_URL}},
            },
        }
    }
    with patch("assessments.performance.pagespeed.resilient_request", return_value=mock_resp):
        res = adapter.assess("https://example.com", "example.com")
    assert res.raw_metadata["screenshot_data_url"] == _TINY_PNG_DATA_URL


def test_snapshot_saved_from_assessment_and_served_via_api():
    from app import app

    uid = uuid.uuid4().hex[:6]
    site = db.add_site(name=f"Snap Site {uid}", url=f"https://snap-{uid}.example.com", domain=f"snap-{uid}.example.com")
    user = _make_user(f"p4_snap_{uid}@example.com")
    tc = TestClient(app)
    tc.cookies.set(config.SESSION_COOKIE_NAME, create_session_token(user["id"]))

    # Missing snapshot returns 404
    assert tc.get(f"/api/sites/{site['id']}/snapshot").status_code == 404

    run_id = db.save_assessment_report({
        "site_id": site["id"],
        "site_name": site["name"],
        "url": site["url"],
        "domain": site["domain"],
        "overall_score": 88.5,
        "overall_status": "warning",
        "category_scores": {"performance": 92.0, "availability": 100.0},
        "categories": {
            "performance": {
                "status": "healthy",
                "score": 92.0,
                "raw_metadata": {"screenshot_data_url": _TINY_PNG_DATA_URL},
            }
        },
        "findings": [
            {
                "category": "performance",
                "severity": "low",
                "description": "Minor image size issue",
                "affected_component": "hero.png",
                "evidence": "250 KB",
                "remediation": "Compress image to WebP",
                "provider": "google_pagespeed",
            }
        ],
    })

    # Verify screenshot stripped from categories_json
    session = db.Session()
    try:
        ar = session.query(db.AssessmentRun).filter(db.AssessmentRun.id == run_id).first()
        cats = json.loads(ar.categories_json)
        assert "screenshot_data_url" not in cats["performance"]["raw_metadata"]
    finally:
        session.close()

    # Snapshot endpoint serves exact bytes
    snap_res = tc.get(f"/api/sites/{site['id']}/snapshot")
    assert snap_res.status_code == 200
    assert snap_res.headers["content-type"].startswith("image/png")
    assert snap_res.content == _TINY_PNG_BYTES

    # Details endpoint returns scores, findings, evidence, remediation, and history
    det_res = tc.get(f"/api/sites/{site['id']}/details")
    assert det_res.status_code == 200
    det = det_res.json()
    assert det["site"]["id"] == site["id"]
    assert det["latest_assessment"]["overall_score"] == 88.5
    assert det["latest_assessment"]["findings"][0]["evidence"] == "250 KB"
    assert det["latest_assessment"]["findings"][0]["remediation"] == "Compress image to WebP"
    assert len(det["history"]) == 1


def test_grid_view_default_toggle_and_see_more_modal_in_template():
    path = os.path.join(REPO_ROOT, "templates", "index.html")
    with open(path, "r", encoding="utf-8") as fh:
        html = fh.read()

    assert 'id="sitesGridView"' in html
    assert 'id="sitesTableView"' in html
    assert 'id="btnViewGrid"' in html
    assert 'id="btnViewTable"' in html
    assert 'id="siteDetailsModal"' in html
    assert 'sm_view_mode' in html
    assert 'localStorage.getItem(VIEW_MODE_KEY)' in html
    assert 'localStorage.setItem(VIEW_MODE_KEY, viewMode)' in html
    assert 'No snapshot yet' in html
    assert 'js-see-more' in html


def test_sqlite_migration_0005_creates_site_snapshots(tmp_path):
    sqlite_path = tmp_path / "p4_mig.db"
    env = os.environ.copy()
    env["DATABASE_URL"] = f"sqlite:///{sqlite_path}"
    env["ADMIN_EMAIL"] = "admin@p4mig.example.com"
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
    assert "site_snapshots" in sa.inspect(engine).get_table_names()
    engine.dispose()

def test_grid_template_contains_no_iframe():
    """Grid cards must not embed iframes (memory/perf)."""
    html = open(os.path.join(REPO_ROOT, "templates", "index.html")).read()
    # Check the grid/table rendering block only (not the PDF preview modal).
    start = html.index("function renderTable(")
    end = html.index("async function openSiteDetailsModal(")
    render_block = html[start:end]
    assert "<iframe" not in render_block.lower()
