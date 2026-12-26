"""
tests/conftest.py
-----------------
Set required environment variables and a fresh temporary SQLite database
before any test module imports app.py or config.py so that:
  - validate_required_env() passes during the test run.
  - Tests work on a fresh clone even when data/ does not exist.
  - Tests never touch or pollute data/monitor.db.

These are test-only values — never use them in production.
"""

import atexit
import os
import shutil
import tempfile

_TEMP_DB_DIR = tempfile.mkdtemp(prefix="site_monitor_test_")
_TEMP_DB_PATH = os.path.join(_TEMP_DB_DIR, "test_monitor.db")
atexit.register(lambda: shutil.rmtree(_TEMP_DB_DIR, ignore_errors=True))

# Must be set before config.py / db.py are imported.
_TEST_VARS = {
    "SECRET_KEY": "test-secret-key-at-least-32-chars-long!!",
    # Fernet key: exactly 32 bytes base64url-encoded.
    "TOKEN_ENCRYPTION_KEY": "dGVzdC10b2tlbi1lbmNyeXB0aW9uLWtleS10ZXN0",
    "ADMIN_EMAIL": "admin@test.example.com",
    "ADMIN_PASSWORD": "test-admin-password",
    "GMAIL_CLIENT_ID": "test-client-id-for-pytest.apps.googleusercontent.com",
    "GMAIL_CLIENT_SECRET": "test-client-secret",
    "ALLOW_SQLITE_FALLBACK": "0",
}

for _k, _v in _TEST_VARS.items():
    os.environ.setdefault(_k, _v)

# Always isolate tests to a temporary database, never data/monitor.db.
os.environ["DATABASE_URL"] = f"sqlite:///{_TEMP_DB_PATH}"
