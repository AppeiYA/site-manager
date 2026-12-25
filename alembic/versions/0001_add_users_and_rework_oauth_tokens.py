"""Add users table and rework oauth_tokens for per-user encrypted tokens.

Revision ID: 0001
Revises:
Create Date: 2025-01-01 00:00:00.000000

What this migration does
------------------------
1. Creates the ``users`` table (email, name, role, is_active, timestamps).
2. Drops the old single-row ``oauth_tokens`` columns that stored a shared,
   unencrypted refresh token (access_token, refresh_token, expires_at,
   user_email, updated_at).
3. Adds the new per-user columns to ``oauth_tokens``:
     - user_id        FK → users.id
     - refresh_token_enc  (Fernet-encrypted, replaces refresh_token)
     - scopes
     - gmail_granted
   The old ``access_token``, ``expires_at``, and ``updated_at`` columns are
   kept because we still use them; only ``refresh_token`` and ``user_email``
   are removed (they had real-looking defaults and are replaced by the new
   design).

Existing token rows are deleted — the first admin must reconnect Gmail.
"""

from alembic import op
import sqlalchemy as sa


revision = "0001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing_tables = set(inspector.get_table_names())

    # ------------------------------------------------------------------
    # 1. users
    # ------------------------------------------------------------------
    if "users" not in existing_tables:
        op.create_table(
            "users",
            sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
            sa.Column("email", sa.String, nullable=False),
            sa.Column("name", sa.String, nullable=True),
            sa.Column("role", sa.String, nullable=False, server_default="member"),
            sa.Column("is_active", sa.Boolean, nullable=False, server_default=sa.text("true")),
            sa.Column("created_at", sa.DateTime, server_default=sa.func.now()),
            sa.Column("updated_at", sa.DateTime, server_default=sa.func.now()),
        )
    existing_user_indexes = {idx["name"] for idx in inspector.get_indexes("users")}
    if "ix_users_email" not in existing_user_indexes:
        op.create_index("ix_users_email", "users", ["email"], unique=True)

    # ------------------------------------------------------------------
    # 2. Seed admin user from ADMIN_EMAIL env var (if set)
    # ------------------------------------------------------------------
    import os
    admin_email = os.getenv("ADMIN_EMAIL", "").lower().strip()
    if admin_email:
        op.execute(
            sa.text(
                "INSERT INTO users (email, name, role, is_active) "
                "VALUES (:email, 'Admin', 'admin', true) "
                "ON CONFLICT (email) DO NOTHING"
            ).bindparams(email=admin_email)
        )

    # ------------------------------------------------------------------
    # 3. Create or rework oauth_tokens
    # ------------------------------------------------------------------
    if "oauth_tokens" not in existing_tables:
        op.create_table(
            "oauth_tokens",
            sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
            sa.Column("user_id", sa.Integer, sa.ForeignKey("users.id"), nullable=True),
            sa.Column("access_token", sa.String, nullable=True),
            sa.Column("refresh_token_enc", sa.String, nullable=True),
            sa.Column("expires_at", sa.DateTime, nullable=True),
            sa.Column("scopes", sa.String, nullable=True),
            sa.Column("gmail_granted", sa.Boolean, server_default=sa.text("false")),
            sa.Column("updated_at", sa.DateTime, server_default=sa.func.now()),
        )
        op.create_index(
            "ix_oauth_tokens_user_id", "oauth_tokens", ["user_id"], unique=True
        )
    else:
        # Wipe stale rows — the old shared token is unusable after this change.
        op.execute("DELETE FROM oauth_tokens")

        existing_cols = {col["name"] for col in inspector.get_columns("oauth_tokens")}
        # Use batch_alter_table so this works on both PostgreSQL and SQLite.
        with op.batch_alter_table("oauth_tokens") as batch_op:
            # Remove old unencrypted / shared columns if present
            for col in ("refresh_token", "user_email"):
                if col in existing_cols:
                    batch_op.drop_column(col)

            # Add new columns if missing
            if "user_id" not in existing_cols:
                batch_op.add_column(
                    sa.Column("user_id", sa.Integer, sa.ForeignKey("users.id"), nullable=True)
                )
            if "refresh_token_enc" not in existing_cols:
                batch_op.add_column(
                    sa.Column("refresh_token_enc", sa.String, nullable=True)
                )
            if "scopes" not in existing_cols:
                batch_op.add_column(
                    sa.Column("scopes", sa.String, nullable=True)
                )
            if "gmail_granted" not in existing_cols:
                batch_op.add_column(
                    sa.Column("gmail_granted", sa.Boolean, server_default=sa.text("false"))
                )

        existing_oauth_indexes = {idx["name"] for idx in inspector.get_indexes("oauth_tokens")}
        if "ix_oauth_tokens_user_id" not in existing_oauth_indexes:
            op.create_index(
                "ix_oauth_tokens_user_id", "oauth_tokens", ["user_id"], unique=True
            )


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing_tables = set(inspector.get_table_names())

    if "oauth_tokens" in existing_tables:
        existing_oauth_indexes = {idx["name"] for idx in inspector.get_indexes("oauth_tokens")}
        if "ix_oauth_tokens_user_id" in existing_oauth_indexes:
            op.drop_index("ix_oauth_tokens_user_id", table_name="oauth_tokens")

        existing_cols = {col["name"] for col in inspector.get_columns("oauth_tokens")}
        with op.batch_alter_table("oauth_tokens") as batch_op:
            for col in ("user_id", "refresh_token_enc", "scopes", "gmail_granted"):
                if col in existing_cols:
                    batch_op.drop_column(col)
            if "refresh_token" not in existing_cols:
                batch_op.add_column(sa.Column("refresh_token", sa.String, nullable=True))
            if "user_email" not in existing_cols:
                batch_op.add_column(sa.Column("user_email", sa.String, nullable=True))

    if "users" in existing_tables:
        existing_user_indexes = {idx["name"] for idx in inspector.get_indexes("users")}
        if "ix_users_email" in existing_user_indexes:
            op.drop_index("ix_users_email", table_name="users")
        op.drop_table("users")
