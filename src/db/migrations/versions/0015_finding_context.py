"""triage: persist decoded command payloads and fleet blast-radius context on findings.

Revision ID: 0015_finding_context
Revises: 0014_vareon_cti
Create Date: 2026-12-22
"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0015_finding_context"
down_revision = "0014_vareon_cti"
branch_labels = None
depends_on = None

JSONType = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    op.add_column("findings", sa.Column("decoded", JSONType, nullable=True))
    op.add_column("findings", sa.Column("fleet", JSONType, nullable=True))


def downgrade() -> None:
    op.drop_column("findings", "fleet")
    op.drop_column("findings", "decoded")
