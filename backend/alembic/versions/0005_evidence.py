"""Source-backed actor, campaign and malware evidence."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table("entity_evidence",
        sa.Column("entity_id", sa.Uuid(), primary_key=True),
        sa.Column("kind", sa.String(), nullable=False),
        sa.Column("external_id", sa.String()),
        sa.Column("details", JSONB, nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        if_not_exists=True)
    op.create_index("ix_entity_evidence_external_id", "entity_evidence", ["external_id"], if_not_exists=True)


def downgrade():
    op.drop_table("entity_evidence")
