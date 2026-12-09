"""Persist configurable poller and worker settings.

Revision ID: 0011_worker_settings
Revises: 0010_worker_controls
Create Date: 2026-12-08
"""

from alembic import op
import sqlalchemy as sa

revision = "0011_worker_settings"
down_revision = "0010_worker_controls"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "worker_controls",
        sa.Column("poll_interval_seconds", sa.Float(), nullable=False, server_default="120"),
    )
    op.add_column(
        "worker_controls",
        sa.Column("hours_back", sa.Integer(), nullable=False, server_default="24"),
    )
    op.add_column(
        "worker_controls",
        sa.Column("include_closed", sa.Boolean(), nullable=False, server_default=sa.false()),
    )
    op.add_column(
        "worker_controls",
        sa.Column("max_alerts", sa.Integer(), nullable=False, server_default="200"),
    )
    op.add_column(
        "worker_controls",
        sa.Column("concurrency", sa.Integer(), nullable=False, server_default="2"),
    )
    op.add_column(
        "worker_controls",
        sa.Column("settings_configured", sa.Boolean(), nullable=False, server_default=sa.false()),
    )


def downgrade() -> None:
    op.drop_column("worker_controls", "settings_configured")
    op.drop_column("worker_controls", "concurrency")
    op.drop_column("worker_controls", "max_alerts")
    op.drop_column("worker_controls", "include_closed")
    op.drop_column("worker_controls", "hours_back")
    op.drop_column("worker_controls", "poll_interval_seconds")
