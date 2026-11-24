"""findings: record whether the model was blind, and what was redacted

Revision ID: 0004_findings_privacy
Revises: 0003_create_findings
Create Date: 2026-11-24
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0004_findings_privacy"
down_revision = "0003_create_findings"
branch_labels = None
depends_on = None


def upgrade() -> None:
    json_type = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")
    # Existing rows were triaged before any protection existed: blind = false, nothing redacted.
    op.add_column("findings", sa.Column("blind", sa.Boolean(), nullable=False, server_default=sa.false()))
    op.add_column("findings", sa.Column("redaction", json_type, nullable=False, server_default=sa.text("'{}'")))


def downgrade() -> None:
    op.drop_column("findings", "redaction")
    op.drop_column("findings", "blind")
