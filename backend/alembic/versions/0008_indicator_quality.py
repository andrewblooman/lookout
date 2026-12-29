"""Indicator context per provider, run statistics, warninglists, trigram search on values."""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

from app.db.search_index import install as install_search_index

revision = "0008"
down_revision = "0007"


def upgrade():
    op.add_column("ioc_sources", sa.Column("threat_type", sa.String()))
    for name in ("families", "actors", "campaigns"):
        op.add_column("ioc_sources", sa.Column(name, postgresql.ARRAY(sa.String()), server_default="{}", nullable=False))
    op.add_column("feeds", sa.Column("last_run_stats", postgresql.JSONB()))
    op.create_table(
        "warninglists",
        sa.Column("name", sa.String(), primary_key=True),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("kind", sa.String(), nullable=False),
        sa.Column("entries", postgresql.JSONB(), nullable=False),
        sa.Column("fetched_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    with op.get_context().autocommit_block():
        install_search_index(op.get_bind(), concurrently=True)


def downgrade():
    op.execute("DROP INDEX IF EXISTS ix_iocs_value_trgm")
    op.drop_table("warninglists")
    op.drop_column("feeds", "last_run_stats")
    for name in ("threat_type", "families", "actors", "campaigns"):
        op.drop_column("ioc_sources", name)
