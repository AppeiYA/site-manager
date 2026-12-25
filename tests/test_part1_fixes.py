"""
tests/test_part1_fixes.py
-------------------------
Regression tests for Part 1 fixes:
  1. Fresh Postgres & legacy/0001 Postgres migrations via Alembic.
  2. Fresh SQLite migration via Alembic (no table-already-exists collision).
  3. Test suite uses an isolated temp database, never data/monitor.db.
  4. Scheduled daily run calls mailer even without a sender OAuth token
     (SMTP fallback reachable) and records SENT / FAILED.
  5. OAuth token refresh only revokes tokens on error == "invalid_grant".
  6. Dashboard table escapes untrusted values and removes inline onclick strings.
  7. Dashboard displays signed-in user and hides add/delete from members.
  8. OAuth state cookie signs issued_at; cookies are Secure behind proxy.
  9. report_type only accepts Daily or Weekly.
"""

import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import pytest
import sqlalchemy as sa
from fastapi.testclient import TestClient

import config
import db
import mailer
from auth import (
    STATE_COOKIE_NAME,
    build_oauth_cookie_value,
    create_session_token,
    parse_oauth_cookie_value,
)


REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXPECTED_TABLES = {
    "users",
    "monitored_sites",
    "check_results",
    "report_history",
    "oauth_tokens",
    "assessment_runs",
    "assessment_findings",
    "app_settings",
    "site_overrides",
    "audit_logs",
    "site_snapshots",
}


def _find_pg_bin() -> str | None:
    for candidate in (
        "/usr/lib/postgresql/18/bin",
        "/usr/lib/postgresql/17/bin",
        "/usr/lib/postgresql/16/bin",
        "/usr/lib/postgresql/15/bin",
        "/usr/lib/postgresql/14/bin",
    ):
        if os.path.exists(os.path.join(candidate, "initdb")):
            return candidate
    initdb = shutil.which("initdb")
    return os.path.dirname(initdb) if initdb else None


def _run_alembic(db_url: str, *args: str, admin_email: str = "admin@migtest.example.com"):
    env = os.environ.copy()
    env["DATABASE_URL"] = db_url
    env["ADMIN_EMAIL"] = admin_email
    env.pop("SKIP_DB_CREATE_ALL", None)
    return subprocess.run(
        [sys.executable, "-m", "alembic", *args],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
    )


def _make_user(email: str, role: str = "member", name: str = "Test User") -> dict:
    session = db.Session()
    try:
        row = session.query(db.User).filter(db.User.email == email).first()
        if row is None:
            row = db.User(email=email, name=name, role=role, is_active=True)
            session.add(row)
        else:
            row.name = name
            row.role = role
            row.is_active = True
        session.commit()
        session.refresh(row)
        return db._user_to_dict(row)
    finally:
        session.close()


# ============================================================================
# 1. PostgreSQL migration tests (ephemeral cluster or TEST_POSTGRES_URL)
# ============================================================================

@pytest.fixture(scope="module")
def pg_server_url():
    """
    Yield a PostgreSQL admin URL.
    Uses TEST_POSTGRES_URL if set; otherwise starts an ephemeral local Postgres
    cluster in a temp directory (and tears it down afterwards).
    """
    if getattr(os, "geteuid", lambda: None)() == 0:
        pytest.skip("PostgreSQL migration tests are skipped when running as root.")

    env_url = os.getenv("TEST_POSTGRES_URL")
    if env_url:
        yield env_url
        return

    pg_bin = _find_pg_bin()
    if not pg_bin:
        pytest.fail("Neither TEST_POSTGRES_URL nor local PostgreSQL binaries are available.")

    tmpdir = tempfile.mkdtemp(prefix="sm_pg_test_")
    data_dir = os.path.join(tmpdir, "data")
    sock_dir = os.path.join(tmpdir, "sock")
    log_file = os.path.join(tmpdir, "postgres.log")
    os.makedirs(sock_dir, exist_ok=True)

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]

    try:
        subprocess.run(
            [
                os.path.join(pg_bin, "initdb"),
                "-D", data_dir,
                "-U", "postgres",
                "--auth=trust",
                "--encoding=UTF8",
                "--locale=C",
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        pg_opts = f"-h 127.0.0.1 -p {port} -k {sock_dir}"
        subprocess.run(
            [
                os.path.join(pg_bin, "pg_ctl"),
                "-D", data_dir,
                "-l", log_file,
                "-o", pg_opts,
                "-w",
                "start",
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        yield f"postgresql+psycopg2://postgres@127.0.0.1:{port}/postgres"
    finally:
        subprocess.run(
            [os.path.join(pg_bin, "pg_ctl"), "-D", data_dir, "-m", "immediate", "stop"],
            capture_output=True,
            text=True,
        )
        shutil.rmtree(tmpdir, ignore_errors=True)


def _create_temp_pg_db(admin_url: str) -> str:
    db_name = f"sm_mig_{uuid.uuid4().hex[:10]}"
    engine = sa.create_engine(admin_url, isolation_level="AUTOCOMMIT")
    with engine.connect() as conn:
        conn.execute(sa.text(f'CREATE DATABASE "{db_name}"'))
    engine.dispose()
    base = admin_url.rsplit("/", 1)[0]
    return f"{base}/{db_name}"


def _drop_temp_pg_db(admin_url: str, db_url: str) -> None:
    db_name = db_url.rsplit("/", 1)[1]
    engine = sa.create_engine(admin_url, isolation_level="AUTOCOMMIT")
    with engine.connect() as conn:
        conn.execute(
            sa.text(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                "WHERE datname = :name AND pid <> pg_backend_pid()"
            ),
            {"name": db_name},
        )
        conn.execute(sa.text(f'DROP DATABASE IF EXISTS "{db_name}"'))
    engine.dispose()


def test_postgres_migration_from_empty_db(pg_server_url):
    db_url = _create_temp_pg_db(pg_server_url)
    try:
        res = _run_alembic(db_url, "upgrade", "head")
        assert res.returncode == 0, f"alembic failed:\nSTDOUT: {res.stdout}\nSTDERR: {res.stderr}"

        engine = sa.create_engine(db_url)
        insp = sa.inspect(engine)
        tables = set(insp.get_table_names())
        assert EXPECTED_TABLES.issubset(tables)

        oauth_cols = {c["name"] for c in insp.get_columns("oauth_tokens")}
        assert {"user_id", "refresh_token_enc", "scopes", "gmail_granted"}.issubset(oauth_cols)
        assert "refresh_token" not in oauth_cols
        assert "user_email" not in oauth_cols

        with engine.connect() as conn:
            ver = conn.execute(sa.text("SELECT version_num FROM alembic_version")).scalar()
            assert ver == "0005"
            admin_count = conn.execute(
                sa.text("SELECT COUNT(*) FROM users WHERE email = 'admin@migtest.example.com'")
            ).scalar()
            assert admin_count == 1
        engine.dispose()
    finally:
        _drop_temp_pg_db(pg_server_url, db_url)


def test_postgres_migration_from_legacy_db(pg_server_url):
    db_url = _create_temp_pg_db(pg_server_url)
    try:
        engine = sa.create_engine(db_url)
        with engine.begin() as conn:
            # Simulate pre-0001 legacy schema with old oauth_tokens + existing site
            conn.execute(
                sa.text(
                    """
                    CREATE TABLE oauth_tokens (
                        id SERIAL PRIMARY KEY,
                        access_token VARCHAR,
                        refresh_token VARCHAR,
                        expires_at TIMESTAMP,
                        user_email VARCHAR,
                        updated_at TIMESTAMP
                    );
                    INSERT INTO oauth_tokens (access_token, refresh_token, user_email)
                    VALUES ('old_access', 'old_refresh', 'legacy@example.com');

                    CREATE TABLE monitored_sites (
                        id SERIAL PRIMARY KEY,
                        name VARCHAR NOT NULL,
                        url VARCHAR NOT NULL UNIQUE,
                        domain VARCHAR NOT NULL,
                        created_at TIMESTAMP DEFAULT NOW()
                    );
                    INSERT INTO monitored_sites (name, url, domain)
                    VALUES ('Legacy Site', 'https://legacy.example.com', 'legacy.example.com');
                    """
                )
            )
        engine.dispose()

        res = _run_alembic(db_url, "upgrade", "head")
        assert res.returncode == 0, f"alembic failed:\nSTDOUT: {res.stdout}\nSTDERR: {res.stderr}"

        engine = sa.create_engine(db_url)
        insp = sa.inspect(engine)
        assert EXPECTED_TABLES.issubset(set(insp.get_table_names()))

        oauth_cols = {c["name"] for c in insp.get_columns("oauth_tokens")}
        assert {"user_id", "refresh_token_enc", "scopes", "gmail_granted"}.issubset(oauth_cols)
        assert "refresh_token" not in oauth_cols
        assert "user_email" not in oauth_cols

        with engine.connect() as conn:
            # Old tokens wiped
            assert conn.execute(sa.text("SELECT COUNT(*) FROM oauth_tokens")).scalar() == 0
            # Existing monitored_sites preserved
            sites = conn.execute(sa.text("SELECT name FROM monitored_sites")).fetchall()
            assert [s[0] for s in sites] == ["Legacy Site"]
        engine.dispose()
    finally:
        _drop_temp_pg_db(pg_server_url, db_url)


def test_postgres_migration_from_0001_to_head(pg_server_url):
    db_url = _create_temp_pg_db(pg_server_url)
    try:
        # Step 1: upgrade to 0001 only (simulate existing production DB)
        res1 = _run_alembic(db_url, "upgrade", "0001")
        assert res1.returncode == 0, f"upgrade 0001 failed:\n{res1.stderr}"

        engine = sa.create_engine(db_url)
        with engine.begin() as conn:
            conn.execute(
                sa.text(
                    "INSERT INTO users (email, name, role, is_active) "
                    "VALUES ('keepme@example.com', 'Keep Me', 'member', true)"
                )
            )
        engine.dispose()

        # Step 2: upgrade from 0001 to head (0002)
        res2 = _run_alembic(db_url, "upgrade", "head")
        assert res2.returncode == 0, f"upgrade head failed:\n{res2.stderr}"

        engine = sa.create_engine(db_url)
        insp = sa.inspect(engine)
        assert EXPECTED_TABLES.issubset(set(insp.get_table_names()))
        with engine.connect() as conn:
            ver = conn.execute(sa.text("SELECT version_num FROM alembic_version")).scalar()
            assert ver == "0005"
            user_exists = conn.execute(
                sa.text("SELECT COUNT(*) FROM users WHERE email = 'keepme@example.com'")
            ).scalar()
            assert user_exists == 1
        engine.dispose()
    finally:
        _drop_temp_pg_db(pg_server_url, db_url)


# ============================================================================
# 2. SQLite migration test (no import-time create_all collision)
# ============================================================================

def test_sqlite_alembic_upgrade_head_fresh_db(tmp_path):
    sqlite_path = tmp_path / "fresh_alembic.db"
    db_url = f"sqlite:///{sqlite_path}"

    res = _run_alembic(db_url, "upgrade", "head")
    assert res.returncode == 0, f"SQLite alembic failed:\nSTDOUT: {res.stdout}\nSTDERR: {res.stderr}"

    engine = sa.create_engine(db_url)
    insp = sa.inspect(engine)
    assert EXPECTED_TABLES.issubset(set(insp.get_table_names()))
    engine.dispose()


# ============================================================================
# 3. Tests use a temporary database, never data/monitor.db
# ============================================================================

def test_tests_use_temporary_sqlite_db():
    assert config.DATABASE_URL.startswith("sqlite:///")
    assert "data/monitor.db" not in config.DATABASE_URL
    assert "site_monitor_test_" in config.DATABASE_URL


# ============================================================================
# 4. Scheduled daily run reaches SMTP fallback and records SENT / FAILED
# ============================================================================

def test_scheduled_daily_run_calls_mailer_without_sender_token():
    import app as app_mod

    fake_results = [
        {
            "site_name": "Demo",
            "url": "https://demo.example.com",
            "is_up": True,
            "response_time_ms": 100.0,
            "error_message": None,
            "ssl_expiry": None,
            "domain_expiry": None,
        }
    ]
    with patch("runner.checks.run_all_checks", return_value=fake_results), \
         patch("runner.checks.assess_single_site", return_value={"site_name": "Demo"}), \
         patch.object(app_mod.db, "get_all_sites", return_value=[{"id": 1, "name": "Demo", "url": "https://demo.example.com", "domain": "demo.example.com"}]), \
         patch.object(app_mod.db, "save_results"), \
         patch.object(app_mod.db, "get_sender_token", return_value=None), \
         patch.object(app_mod, "generate_pdf_report"), \
         patch.object(app_mod.report, "build_daily_report_html", return_value="<p>ok</p>"), \
         patch.object(app_mod.mailer, "send_email") as mock_send, \
         patch.object(app_mod.db, "save_report_history") as mock_hist, \
         patch.dict(os.environ, {"AUTO_SEND_EMAIL": "1"}):
        app_mod._scheduled_daily_run()

    mock_send.assert_called_once()
    mock_hist.assert_called_once()
    assert mock_hist.call_args[0][3] == "SENT"


def test_scheduled_daily_run_records_failed_when_mailer_raises():
    import app as app_mod

    fake_results = [
        {
            "site_name": "Demo",
            "url": "https://demo.example.com",
            "is_up": True,
            "response_time_ms": 100.0,
            "error_message": None,
            "ssl_expiry": None,
            "domain_expiry": None,
        }
    ]
    with patch("runner.checks.run_all_checks", return_value=fake_results), \
         patch("runner.checks.assess_single_site", return_value={"site_name": "Demo"}), \
         patch.object(app_mod.db, "get_all_sites", return_value=[{"id": 1, "name": "Demo", "url": "https://demo.example.com", "domain": "demo.example.com"}]), \
         patch.object(app_mod.db, "save_results"), \
         patch.object(app_mod.db, "get_sender_token", return_value=None), \
         patch.object(app_mod, "generate_pdf_report"), \
         patch.object(app_mod.report, "build_daily_report_html", return_value="<p>ok</p>"), \
         patch.object(app_mod.mailer, "send_email", side_effect=RuntimeError("SMTP down")), \
         patch.object(app_mod.db, "save_report_history") as mock_hist, \
         patch.dict(os.environ, {"AUTO_SEND_EMAIL": "1"}):
        app_mod._scheduled_daily_run()

    mock_hist.assert_called_once()
    assert mock_hist.call_args[0][3] == "FAILED"


# ============================================================================
# 5. OAuth token refresh revokes only on invalid_grant
# ============================================================================

@pytest.mark.parametrize(
    "status_code,json_body,should_revoke",
    [
        (500, {"error": "server_error"}, False),
        (503, {"error": "temporarily_unavailable"}, False),
        (429, {"error": "rate_limit_exceeded"}, False),
        (400, {"error": "invalid_request"}, False),
        (400, {"error": "invalid_grant"}, True),
    ],
)
def test_token_refresh_revokes_only_on_invalid_grant(status_code, json_body, should_revoke):
    user = _make_user(f"refresh_{status_code}_{json_body['error']}@example.com")
    expired = datetime.now(timezone.utc) - timedelta(hours=1)
    token_data = {
        "access_token": "expired_tok",
        "refresh_token": "valid_refresh_tok",
        "expires_at": expired,
    }

    mock_resp = MagicMock()
    mock_resp.status_code = status_code
    mock_resp.json.return_value = json_body
    mock_resp.text = str(json_body)

    with patch.object(mailer.db, "get_oauth_tokens", return_value=token_data), \
         patch.object(mailer.db, "get_user_by_id", return_value=user), \
         patch.object(mailer.requests, "post", return_value=mock_resp), \
         patch.object(mailer.db, "revoke_oauth_tokens") as mock_revoke:
        result = mailer.get_valid_access_token(user_id=user["id"])

    assert result is None
    if should_revoke:
        mock_revoke.assert_called_once_with(user["id"])
    else:
        mock_revoke.assert_not_called()


# ============================================================================
# 6 & 7. XSS escaping, no inline onclick, current_user displayed, role-gated UI
# ============================================================================

def test_index_template_escapes_table_and_removes_inline_onclick():
    path = os.path.join(REPO_ROOT, "templates", "index.html")
    with open(path, "r", encoding="utf-8") as fh:
        html = fh.read()

    assert "onclick=\"openOverrideModal" not in html
    assert "onclick=\"deleteSite(" not in html
    assert "escapeHtml(site.site_name)" in html
    assert "escapeHtml(threatText)" in html
    assert "escapeHtml(safeHttpUrl(site.url))" in html
    assert "js-override-site" in html
    assert "js-delete-site" in html


def test_dashboard_shows_current_user_and_hides_admin_controls_from_member():
    from app import app

    admin = _make_user("ui_admin@example.com", role="admin", name="Ada Admin")
    member = _make_user("ui_member@example.com", role="member", name="Max Member")

    admin_tc = TestClient(app, cookies={config.SESSION_COOKIE_NAME: create_session_token(admin["id"])})
    res_admin = admin_tc.get("/")
    assert res_admin.status_code == 200
    assert "Ada Admin" in res_admin.text
    assert "ui_admin@example.com" in res_admin.text
    assert "btnAddSite" in res_admin.text
    assert "IS_ADMIN = true" in res_admin.text
    assert "/logout" in res_admin.text

    member_tc = TestClient(app, cookies={config.SESSION_COOKIE_NAME: create_session_token(member["id"])})
    res_member = member_tc.get("/")
    assert res_member.status_code == 200
    assert "Max Member" in res_member.text
    assert "ui_member@example.com" in res_member.text
    assert "btnAddSite" not in res_member.text
    assert "IS_ADMIN = false" in res_member.text
    assert "/logout" in res_member.text


# ============================================================================
# 8. OAuth cookie signs issued_at; Secure flag respects X-Forwarded-Proto
# ============================================================================

def test_oauth_state_cookie_rejects_tampered_issued_at():
    cookie = build_oauth_cookie_value("state_abc", "verifier_xyz")
    assert parse_oauth_cookie_value(cookie) == ("state_abc", "verifier_xyz")

    issued_at_str, payload, sig = cookie.split(".", 2)
    tampered = f"{int(issued_at_str) + 3600}.{payload}.{sig}"
    assert parse_oauth_cookie_value(tampered) is None


def test_auth_cookie_secure_behind_proxy():
    from app import app

    tc = TestClient(app, raise_server_exceptions=False)
    res = tc.get(
        "/auth/google",
        headers={"X-Forwarded-Proto": "https"},
        follow_redirects=False,
    )
    assert res.status_code in (302, 303, 307)
    set_cookie = res.headers.get("set-cookie", "")
    assert STATE_COOKIE_NAME in set_cookie
    assert "secure" in set_cookie.lower()


# ============================================================================
# 9. report_type validation
# ============================================================================

def test_report_type_rejects_invalid_values():
    from app import app

    admin = _make_user("rt_admin@example.com", role="admin")
    tc = TestClient(app, cookies={config.SESSION_COOKIE_NAME: create_session_token(admin["id"])})

    res_pdf = tc.get("/api/pdf/latest?report_type=../../etc/passwd")
    assert res_pdf.status_code == 400

    res_email = tc.post("/api/send-email", json={"report_type": "Monthly"})
    assert res_email.status_code == 400
