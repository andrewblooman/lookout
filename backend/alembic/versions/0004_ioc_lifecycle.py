"""Record source and analyst history without altering existing indicators."""
from alembic import op
import sqlalchemy as sa

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table("ioc_sources",
        sa.Column("ioc_id", sa.Uuid(), sa.ForeignKey("iocs.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("provider", sa.String(), primary_key=True),
        sa.Column("first_recorded", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("last_recorded", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("confidence", sa.Integer(), nullable=False), if_not_exists=True)
    op.create_table("ioc_reviews",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("ioc_id", sa.Uuid(), sa.ForeignKey("iocs.id", ondelete="CASCADE"), nullable=False),
        sa.Column("decision", sa.String(), nullable=False),
        sa.Column("reason", sa.String(), nullable=False),
        sa.Column("recorded", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        if_not_exists=True)
    op.create_index("ix_ioc_reviews_ioc_id", "ioc_reviews", ["ioc_id"], if_not_exists=True)


def downgrade():
    op.drop_table("ioc_reviews")
    op.drop_table("ioc_sources")
