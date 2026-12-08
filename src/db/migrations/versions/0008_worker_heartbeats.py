"""Persist heartbeat and status for external triage worker processes.

Revision ID: 0008_worker_heartbeats
Revises: 0007_ngsiem_search
Create Date: 2026-12-08
"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0008_worker_heartbeats"
down_revision = "0007_ngsiem_search"
branch_labels = None
depends_on = None


def upgrade() -> None:
    json_type = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")
    op.create_table(
        "worker_heartbeats",
        sa.Column("worker_id", sa.String(length=128), primary_key=True),
        sa.Column("state", sa.String(length=16), nullable=False, server_default="running"),
        sa.Column("started_at", sa.DateTime(), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(), nullable=False),
        sa.Column("stopped_at", sa.DateTime(), nullable=True),
        sa.Column("snapshot", json_type, nullable=False, server_default=sa.text("'{}'")),
    )
    op.create_index(
        "ix_worker_heartbeats_state_seen",
        "worker_heartbeats",
        ["state", "last_seen_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_worker_heartbeats_state_seen", table_name="worker_heartbeats")
    op.drop_table("worker_heartbeats")
