"""cti: generalized multi-IOC lookup cache and per-finding Vareon CTI context.

Revision ID: 0014_vareon_cti
Revises: 0013_incident_reports
Create Date: 2026-12-21
"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0014_vareon_cti"
down_revision = "0013_incident_reports"
branch_labels = None
depends_on = None

JSONType = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    op.create_table(
        "cti_lookups",
        sa.Column("ioc_type", sa.String(16), primary_key=True),
        sa.Column("ioc_value", sa.String(512), primary_key=True),
        sa.Column("source", sa.String(32), primary_key=True),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column("data", JSONType, nullable=False),
        sa.Column("checked_at", sa.DateTime(), nullable=False),
    )
    op.add_column("findings", sa.Column("cti", JSONType, nullable=True))


def downgrade() -> None:
    op.drop_column("findings", "cti")
    op.drop_table("cti_lookups")
