"""create jobs

Revision ID: 0002_create_jobs
Revises: 0001_create_detections
Create Date: 2026-11-23
"""
from alembic import op
import sqlalchemy as sa

revision = "0002_create_jobs"
down_revision = "0001_create_detections"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "jobs",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("detection_id", sa.String(255), sa.ForeignKey("detections.id"), nullable=False),
        sa.Column("state", sa.String(16), nullable=False),
        sa.Column("priority", sa.Integer(), nullable=False),
        sa.Column("attempts", sa.Integer(), nullable=False),
        sa.Column("max_attempts", sa.Integer(), nullable=False),
        sa.Column("available_at", sa.DateTime(), nullable=False),
        sa.Column("locked_by", sa.String(128), nullable=True),
        sa.Column("locked_until", sa.DateTime(), nullable=True),
        sa.Column("started_at", sa.DateTime(), nullable=True),
        sa.Column("finished_at", sa.DateTime(), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
    )
    op.create_index("ix_jobs_claim", "jobs", ["state", "available_at", "priority"])
    op.create_index("ix_jobs_detection", "jobs", ["detection_id"])


def downgrade() -> None:
    op.drop_index("ix_jobs_detection", table_name="jobs")
    op.drop_index("ix_jobs_claim", table_name="jobs")
    op.drop_table("jobs")
