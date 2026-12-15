"""Keep the draft incident reports that were made.

Revision ID: 0013_incident_reports
Revises: 0012_ngsiem_window_setting
Create Date: 2026-12-15
"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0013_incident_reports"
down_revision = "0012_ngsiem_window_setting"
branch_labels = None
depends_on = None

JSONType = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    op.create_table(
        "incident_reports",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("title", sa.Text(), nullable=False),
        sa.Column("detection_id", sa.String(255), nullable=False),
        sa.Column("host", sa.String(255)),
        sa.Column("severity", sa.String(32)),
        sa.Column("priority", sa.String(8)),
        sa.Column("alert_count", sa.Integer(), nullable=False),
        sa.Column("document", JSONType, nullable=False),
        sa.Column("created_by", sa.String(128)),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
    )
    op.create_index("ix_incident_reports_created", "incident_reports", ["created_at"])


def downgrade() -> None:
    op.drop_index("ix_incident_reports_created", table_name="incident_reports")
    op.drop_table("incident_reports")
