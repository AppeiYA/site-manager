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
    # ------------------------------------------------------------------
    # 1. users
    # ------------------------------------------------------------------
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
    # 3. Rework oauth_tokens
    # ------------------------------------------------------------------
    # Wipe stale rows — the old shared token is unusable after this change.
    op.execute("DELETE FROM oauth_tokens")

    # Drop columns that no longer belong in the new schema.
    # We use batch_alter_table so this works on both PostgreSQL and SQLite.
    with op.batch_alter_table("oauth_tokens") as batch_op:
        # Remove old unencrypted / shared columns
        for col in ("refresh_token", "user_email"):
            try:
                batch_op.drop_column(col)
            except Exception:
                pass  # Column may not exist on a fresh DB

        # Add new columns
        batch_op.add_column(
            sa.Column("user_id", sa.Integer, sa.ForeignKey("users.id"), nullable=True)
        )
        batch_op.add_column(
            sa.Column("refresh_token_enc", sa.String, nullable=True)
        )
        batch_op.add_column(
            sa.Column("scopes", sa.String, nullable=True)
        )
        batch_op.add_column(
            sa.Column("gmail_granted", sa.Boolean, server_default=sa.text("false"))
        )

    op.create_index(
        "ix_oauth_tokens_user_id", "oauth_tokens", ["user_id"], unique=True
    )


def downgrade() -> None:
    op.drop_index("ix_oauth_tokens_user_id", table_name="oauth_tokens")
    with op.batch_alter_table("oauth_tokens") as batch_op:
        for col in ("user_id", "refresh_token_enc", "scopes", "gmail_granted"):
            try:
                batch_op.drop_column(col)
            except Exception:
                pass
        batch_op.add_column(sa.Column("refresh_token", sa.String, nullable=True))
        batch_op.add_column(sa.Column("user_email", sa.String, nullable=True))

    op.drop_index("ix_users_email", table_name="users")
    op.drop_table("users")
