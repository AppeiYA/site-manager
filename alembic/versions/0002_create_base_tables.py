"""Ensure all base application tables exist.

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-25 00:00:00.000000

Revision 0001 may already be applied in production on databases whose base
tables were created by SQLAlchemy ``create_all``.  This revision idempotently
creates any missing base tables so that:
  - A fresh empty database running ``alembic upgrade head`` gets the full schema.
  - A database already at ``0001`` safely advances to ``0002`` with no data loss.
"""

from alembic import op
import sqlalchemy as sa


revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing_tables = set(inspector.get_table_names())

    if "monitored_sites" not in existing_tables:
        op.create_table(
            "monitored_sites",
            sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
            sa.Column("name", sa.String, nullable=False),
            sa.Column("url", sa.String, nullable=False, unique=True),
            sa.Column("domain", sa.String, nullable=False),
            sa.Column("created_at", sa.DateTime, server_default=sa.func.now()),
        )

    if "check_results" not in existing_tables:
        op.create_table(
            "check_results",
            sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
            sa.Column("timestamp", sa.DateTime, server_default=sa.func.now()),
            sa.Column("site_name", sa.String, nullable=True),
            sa.Column("url", sa.String, nullable=True),
            sa.Column("is_up", sa.Boolean, nullable=True),
            sa.Column("http_status", sa.Integer, nullable=True),
            sa.Column("response_time_ms", sa.Float, nullable=True),
            sa.Column("is_slow", sa.Boolean, server_default=sa.text("false")),
            sa.Column("error_message", sa.String, nullable=True),
            sa.Column("ssl_expiry", sa.DateTime, nullable=True),
            sa.Column("ssl_error", sa.String, nullable=True),
            sa.Column("domain_expiry", sa.DateTime, nullable=True),
            sa.Column("domain_error", sa.String, nullable=True),
        )
        op.create_index("ix_check_results_timestamp", "check_results", ["timestamp"])
        op.create_index("ix_check_results_site_name", "check_results", ["site_name"])

    if "report_history" not in existing_tables:
        op.create_table(
            "report_history",
            sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
            sa.Column("timestamp", sa.DateTime, server_default=sa.func.now()),
            sa.Column("report_type", sa.String, nullable=True),
            sa.Column("recipient", sa.String, nullable=True),
            sa.Column("pdf_path", sa.String, nullable=True),
            sa.Column("pdf_bytes", sa.LargeBinary, nullable=True),
            sa.Column("status", sa.String, nullable=True),
        )
        op.create_index("ix_report_history_timestamp", "report_history", ["timestamp"])

    if "assessment_runs" not in existing_tables:
        op.create_table(
            "assessment_runs",
            sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
            sa.Column("timestamp", sa.DateTime, server_default=sa.func.now()),
            sa.Column("site_name", sa.String, nullable=True),
            sa.Column("url", sa.String, nullable=True),
            sa.Column("domain", sa.String, nullable=True),
            sa.Column("overall_score", sa.Float, nullable=True),
            sa.Column("overall_status", sa.String, server_default="unknown"),
            sa.Column("availability_score", sa.Float, nullable=True),
            sa.Column("performance_score", sa.Float, nullable=True),
            sa.Column("security_score", sa.Float, nullable=True),
            sa.Column("dns_score", sa.Float, nullable=True),
            sa.Column("ssl_score", sa.Float, nullable=True),
            sa.Column("malware_status", sa.String, nullable=True),
            sa.Column("categories_json", sa.Text, nullable=True),
            sa.Column("total_findings", sa.Integer, server_default=sa.text("0")),
        )
        op.create_index("ix_assessment_runs_timestamp", "assessment_runs", ["timestamp"])
        op.create_index("ix_assessment_runs_site_name", "assessment_runs", ["site_name"])

    if "assessment_findings" not in existing_tables:
        op.create_table(
            "assessment_findings",
            sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
            sa.Column("run_id", sa.Integer, nullable=True),
            sa.Column("timestamp", sa.DateTime, server_default=sa.func.now()),
            sa.Column("site_name", sa.String, nullable=True),
            sa.Column("category", sa.String, nullable=True),
            sa.Column("severity", sa.String, nullable=True),
            sa.Column("description", sa.String, nullable=True),
            sa.Column("affected_component", sa.String, nullable=True),
            sa.Column("evidence", sa.Text, nullable=True),
            sa.Column("remediation", sa.Text, nullable=True),
            sa.Column("provider", sa.String, nullable=True),
        )
        op.create_index("ix_assessment_findings_run_id", "assessment_findings", ["run_id"])
        op.create_index("ix_assessment_findings_site_name", "assessment_findings", ["site_name"])


def downgrade() -> None:
    # Base tables may have pre-existed 0002 on upgraded production databases,
    # so downgrade is intentionally a no-op to prevent accidental data loss.
    pass
