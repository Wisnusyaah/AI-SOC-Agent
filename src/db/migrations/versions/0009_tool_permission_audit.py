"""Persist triage guard tool permission decisions.

Revision ID: 0009_tool_permission_audit
Revises: 0008_worker_heartbeats
Create Date: 2026-12-08
"""

from alembic import op
import sqlalchemy as sa

revision = "0009_tool_permission_audit"
down_revision = "0008_worker_heartbeats"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "tool_permission_audits",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("detection_id", sa.String(length=255), nullable=True),
        sa.Column("tool_name", sa.String(length=128), nullable=False),
        sa.Column("decision", sa.String(length=16), nullable=False),
        sa.Column("reason", sa.String(length=256), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
    )
    op.create_index(
        "ix_tool_permission_audits_detection",
        "tool_permission_audits",
        ["detection_id", "created_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_tool_permission_audits_detection", table_name="tool_permission_audits")
    op.drop_table("tool_permission_audits")
