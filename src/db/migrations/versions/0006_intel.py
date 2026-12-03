"""intel: the lookup cache and what the model was shown with each finding

Revision ID: 0006_intel
Revises: 0005_findings_assessment
Create Date: 2026-12-02
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0006_intel"
down_revision = "0005_findings_assessment"
branch_labels = None
depends_on = None


def upgrade() -> None:
    json_type = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")
    op.create_table(
        "intel_lookups",
        sa.Column("sha256", sa.String(64), primary_key=True),
        sa.Column("source", sa.String(32), primary_key=True),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column("data", json_type, nullable=False),
        sa.Column("checked_at", sa.DateTime(), nullable=False),
    )
    # Nullable: findings made before this, or without a lookup, have none.
    op.add_column("findings", sa.Column("intel", json_type, nullable=True))


def downgrade() -> None:
    op.drop_column("findings", "intel")
    op.drop_table("intel_lookups")
