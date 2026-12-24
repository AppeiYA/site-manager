"""
tests/conftest.py
-----------------
Set required environment variables before any test module imports app.py or
config.py so that validate_required_env() passes during the test run.

These are test-only values — never use them in production.
"""

import os

# Must be set before config.py is imported.
_TEST_VARS = {
    "SECRET_KEY": "test-secret-key-at-least-32-chars-long!!",
    # Fernet key: exactly 32 bytes base64url-encoded.
    "TOKEN_ENCRYPTION_KEY": "dGVzdC10b2tlbi1lbmNyeXB0aW9uLWtleS10ZXN0",
    "ADMIN_EMAIL": "admin@test.example.com",
    "GMAIL_CLIENT_ID": "test-client-id-for-pytest.apps.googleusercontent.com",
    "GMAIL_CLIENT_SECRET": "test-client-secret",
    # Use SQLite so tests run without a Postgres instance.
    "DATABASE_URL": "sqlite:///data/monitor.db",
    "ALLOW_SQLITE_FALLBACK": "1",
}

for _k, _v in _TEST_VARS.items():
    os.environ.setdefault(_k, _v)
