"""Add a configurable maximum NGSIEM search window.

Revision ID: 0012_ngsiem_window_setting
Revises: 0011_worker_settings
Create Date: 2026-12-08
"""

from alembic import op
import sqlalchemy as sa

revision = "0012_ngsiem_window_setting"
down_revision = "0011_worker_settings"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "worker_controls",
        sa.Column("ngsiem_max_window_hours", sa.Integer(), nullable=False, server_default="168"),
    )


def downgrade() -> None:
    op.drop_column("worker_controls", "ngsiem_max_window_hours")
