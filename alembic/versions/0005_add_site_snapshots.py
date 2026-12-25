"""Add site_snapshots table for PageSpeed (Lighthouse) screenshots.

Revision ID: 0005
Revises: 0004
Create Date: 2026-12-25 00:00:00.000000
"""

from alembic import op
import sqlalchemy as sa


revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if "site_snapshots" not in inspector.get_table_names():
        op.create_table(
            "site_snapshots",
            sa.Column(
                "site_id",
                sa.Integer,
                sa.ForeignKey(
                    "monitored_sites.id",
                    name="fk_site_snapshots_site_id",
                    ondelete="CASCADE",
                ),
                primary_key=True,
            ),
            sa.Column("content_type", sa.String, nullable=False),
            sa.Column("image_bytes", sa.LargeBinary, nullable=False),
            sa.Column("captured_at", sa.DateTime, server_default=sa.func.now()),
        )


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if "site_snapshots" in inspector.get_table_names():
        op.drop_table("site_snapshots")
