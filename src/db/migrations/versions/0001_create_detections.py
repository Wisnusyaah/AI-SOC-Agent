"""create detections

Revision ID: 0001_create_detections
Revises:
Create Date: 2026-11-19
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0001_create_detections"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    json_type = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")
    op.create_table(
        "detections",
        sa.Column("id", sa.String(255), primary_key=True),
        sa.Column("endpoint_id", sa.String(128), nullable=False),
        sa.Column("severity", sa.String(32), nullable=True),
        sa.Column("severity_rank", sa.Integer(), nullable=False),
        sa.Column("detection_type", sa.String(32), nullable=True),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("file_hash", sa.String(128), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("first_seen_at", sa.DateTime(), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(), nullable=False),
        sa.Column("source", sa.String(16), nullable=False),
        sa.Column("dedupe_key", sa.String(64), nullable=False),
        sa.Column("state", sa.String(16), nullable=False),
        sa.Column("duplicate_of", sa.String(255), sa.ForeignKey("detections.id"), nullable=True),
        sa.Column("duplicate_count", sa.Integer(), nullable=False),
        sa.Column("last_duplicate_at", sa.DateTime(), nullable=True),
        sa.Column("attempts", sa.Integer(), nullable=False),
        sa.Column("claimed_at", sa.DateTime(), nullable=True),
        sa.Column("claimed_by", sa.String(128), nullable=True),
        sa.Column("processed_at", sa.DateTime(), nullable=True),
        sa.Column("run_ref", sa.String(128), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("payload", json_type, nullable=False),
    )
    op.create_index("ix_detections_endpoint_id", "detections", ["endpoint_id"])
    op.create_index("ix_detections_state_rank", "detections", ["state", "severity_rank", "created_at"])
    op.create_index("ix_detections_dedupe", "detections", ["dedupe_key", "created_at"])


def downgrade() -> None:
    op.drop_index("ix_detections_dedupe", table_name="detections")
    op.drop_index("ix_detections_state_rank", table_name="detections")
    op.drop_index("ix_detections_endpoint_id", table_name="detections")
    op.drop_table("detections")
