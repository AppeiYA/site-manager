"""Add app_settings, site_overrides, and audit_logs tables.

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-25 00:00:00.000000
"""

from alembic import op
import sqlalchemy as sa


revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing_tables = set(inspector.get_table_names())

    if "app_settings" not in existing_tables:
        op.create_table(
            "app_settings",
            sa.Column("key", sa.String, primary_key=True),
            sa.Column("value", sa.Text, nullable=True),
            sa.Column("updated_by_user_id", sa.Integer, sa.ForeignKey("users.id"), nullable=True),
            sa.Column("updated_at", sa.DateTime, server_default=sa.func.now()),
        )

    if "site_overrides" not in existing_tables:
        op.create_table(
            "site_overrides",
            sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
            sa.Column("url", sa.String, nullable=False, unique=True),
            sa.Column("override_threat", sa.Text, nullable=True),
            sa.Column("is_up", sa.Boolean, nullable=True),
            sa.Column("is_bot_defender", sa.Boolean, nullable=True),
            sa.Column("updated_by_user_id", sa.Integer, sa.ForeignKey("users.id"), nullable=True),
            sa.Column("updated_at", sa.DateTime, server_default=sa.func.now()),
        )
        op.create_index("ix_site_overrides_url", "site_overrides", ["url"], unique=True)

    if "audit_logs" not in existing_tables:
        op.create_table(
            "audit_logs",
            sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
            sa.Column("timestamp", sa.DateTime, server_default=sa.func.now()),
            sa.Column("user_id", sa.Integer, sa.ForeignKey("users.id"), nullable=True),
            sa.Column("user_email", sa.String, nullable=True),
            sa.Column("action", sa.String, nullable=False),
            sa.Column("target", sa.String, nullable=True),
            sa.Column("details", sa.Text, nullable=True),
        )
        op.create_index("ix_audit_logs_timestamp", "audit_logs", ["timestamp"])
        op.create_index("ix_audit_logs_action", "audit_logs", ["action"])


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing_tables = set(inspector.get_table_names())

    if "audit_logs" in existing_tables:
        existing_idx = {idx["name"] for idx in inspector.get_indexes("audit_logs")}
        if "ix_audit_logs_action" in existing_idx:
            op.drop_index("ix_audit_logs_action", table_name="audit_logs")
        if "ix_audit_logs_timestamp" in existing_idx:
            op.drop_index("ix_audit_logs_timestamp", table_name="audit_logs")
        op.drop_table("audit_logs")

    if "site_overrides" in existing_tables:
        existing_idx = {idx["name"] for idx in inspector.get_indexes("site_overrides")}
        if "ix_site_overrides_url" in existing_idx:
            op.drop_index("ix_site_overrides_url", table_name="site_overrides")
        op.drop_table("site_overrides")

    if "app_settings" in existing_tables:
        op.drop_table("app_settings")
