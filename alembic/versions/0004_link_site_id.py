"""Link check_results, assessment_runs, and assessment_findings to site_id.

Revision ID: 0004
Revises: 0003
Create Date: 2026-12-25 00:00:00.000000
"""

from alembic import op
import sqlalchemy as sa


revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def _add_site_id_column(table_name: str, inspector) -> None:
    cols = {c["name"] for c in inspector.get_columns(table_name)}
    if "site_id" not in cols:
        with op.batch_alter_table(table_name) as batch_op:
            batch_op.add_column(
                sa.Column(
                    "site_id",
                    sa.Integer,
                    sa.ForeignKey(
                        "monitored_sites.id",
                        name=f"fk_{table_name}_site_id",
                        ondelete="SET NULL",
                    ),
                    nullable=True,
                )
            )
    idxs = {i["name"] for i in inspector.get_indexes(table_name)}
    idx_name = f"ix_{table_name}_site_id"
    if idx_name not in idxs:
        op.create_index(idx_name, table_name, ["site_id"])


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing_tables = set(inspector.get_table_names())

    for table in ("check_results", "assessment_runs", "assessment_findings"):
        if table in existing_tables:
            _add_site_id_column(table, inspector)

    # Best-effort backfill for existing rows that match a monitored_sites entry.
    if "monitored_sites" in existing_tables:
        sites = bind.execute(sa.text("SELECT id, name, url FROM monitored_sites")).fetchall()
        for site_id, site_name, site_url in sites:
            if "check_results" in existing_tables:
                bind.execute(
                    sa.text(
                        "UPDATE check_results SET site_id = :sid "
                        "WHERE site_id IS NULL AND (url = :url OR site_name = :name)"
                    ),
                    {"sid": site_id, "url": site_url, "name": site_name},
                )
            if "assessment_runs" in existing_tables:
                bind.execute(
                    sa.text(
                        "UPDATE assessment_runs SET site_id = :sid "
                        "WHERE site_id IS NULL AND (url = :url OR site_name = :name)"
                    ),
                    {"sid": site_id, "url": site_url, "name": site_name},
                )
            if "assessment_findings" in existing_tables:
                bind.execute(
                    sa.text(
                        "UPDATE assessment_findings SET site_id = :sid "
                        "WHERE site_id IS NULL AND site_name = :name"
                    ),
                    {"sid": site_id, "name": site_name},
                )


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing_tables = set(inspector.get_table_names())

    for table in ("assessment_findings", "assessment_runs", "check_results"):
        if table in existing_tables:
            idx_name = f"ix_{table}_site_id"
            idxs = {i["name"] for i in inspector.get_indexes(table)}
            if idx_name in idxs:
                op.drop_index(idx_name, table_name=table)
            cols = {c["name"] for c in inspector.get_columns(table)}
            if "site_id" in cols:
                with op.batch_alter_table(table) as batch_op:
                    batch_op.drop_column("site_id")
