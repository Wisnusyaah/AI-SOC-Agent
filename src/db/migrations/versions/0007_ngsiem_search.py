"""Store the bounded NGSIEM search shown during triage.

Revision ID: 0007_ngsiem_search
Revises: 0006_intel
Create Date: 2026-12-08
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0007_ngsiem_search"
down_revision = "0006_intel"
branch_labels = None
depends_on = None


def upgrade() -> None:
    json_type = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")
    op.add_column("findings", sa.Column("ngsiem", json_type, nullable=True))


def downgrade() -> None:
    op.drop_column("findings", "ngsiem")
