"""findings: the assessment, the checked quotes and the skill used

Revision ID: 0005_findings_assessment
Revises: 0004_findings_privacy
Create Date: 2026-11-30
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0005_findings_assessment"
down_revision = "0004_findings_privacy"
branch_labels = None
depends_on = None

_COLUMNS = ("assessment", "checks", "extra_findings", "checks_answered", "checks_total", "model_verdict",
            "verdict_note", "skill", "skill_hash")


def upgrade() -> None:
    json_type = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")
    # All nullable: findings made before this have no checks, and the page shows them the old way.
    op.add_column("findings", sa.Column("assessment", json_type, nullable=True))
    op.add_column("findings", sa.Column("checks", json_type, nullable=True))
    op.add_column("findings", sa.Column("extra_findings", json_type, nullable=True))
    op.add_column("findings", sa.Column("checks_answered", sa.Integer(), nullable=True))
    op.add_column("findings", sa.Column("checks_total", sa.Integer(), nullable=True))
    op.add_column("findings", sa.Column("model_verdict", sa.String(32), nullable=True))
    op.add_column("findings", sa.Column("verdict_note", sa.Text(), nullable=True))
    op.add_column("findings", sa.Column("skill", sa.String(64), nullable=True))
    op.add_column("findings", sa.Column("skill_hash", sa.String(16), nullable=True))


def downgrade() -> None:
    for name in reversed(_COLUMNS):
        op.drop_column("findings", name)
