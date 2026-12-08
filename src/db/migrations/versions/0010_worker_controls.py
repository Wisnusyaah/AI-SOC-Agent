"""Persist desired poller and worker runtime state.

Revision ID: 0010_worker_controls
Revises: 0009_tool_permission_audit
Create Date: 2026-12-08
"""

from alembic import op
import sqlalchemy as sa

revision = "0010_worker_controls"
down_revision = "0009_tool_permission_audit"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "worker_controls",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("poller_enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("worker_enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
    )
    controls = sa.table(
        "worker_controls",
        sa.column("id", sa.Integer()),
        sa.column("poller_enabled", sa.Boolean()),
        sa.column("worker_enabled", sa.Boolean()),
    )
    op.bulk_insert(controls, [{"id": 1, "poller_enabled": True, "worker_enabled": True}])


def downgrade() -> None:
    op.drop_table("worker_controls")
