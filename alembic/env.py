"""Alembic environment — reads DATABASE_URL from config at migration time."""

from logging.config import fileConfig

from sqlalchemy import engine_from_config, pool

from alembic import context

# ---------------------------------------------------------------------------
# Alembic Config object (gives access to alembic.ini values)
# ---------------------------------------------------------------------------
config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

# ---------------------------------------------------------------------------
# Import app models so autogenerate can diff the schema
# ---------------------------------------------------------------------------
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

# Prevent db.py from running Base.metadata.create_all() at import time, which
# would collide with Alembic migrations on SQLite.
os.environ["SKIP_DB_CREATE_ALL"] = "1"

import app_config  # noqa: E402  — load env vars before importing config
from db import Base  # noqa: E402
target_metadata = Base.metadata

# ---------------------------------------------------------------------------
# Override sqlalchemy.url with DATABASE_URL from the environment
# ---------------------------------------------------------------------------
import app_config as _ac  # already imported above; just alias for clarity

def _get_url() -> str:
    url = os.getenv("DATABASE_URL")
    if not url:
        import config as app_cfg
        url = app_cfg.DATABASE_URL
    if url.startswith("postgres://"):
        url = url.replace("postgres://", "postgresql+psycopg2://", 1)
    elif url.startswith("postgresql://"):
        url = url.replace("postgresql://", "postgresql+psycopg2://", 1)
    return url


def run_migrations_offline() -> None:
    url = _get_url()
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    cfg = config.get_section(config.config_ini_section, {})
    cfg["sqlalchemy.url"] = _get_url()
    connectable = engine_from_config(
        cfg,
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )
    with connectable.connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata)
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
