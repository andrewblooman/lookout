"""API keys, IOC reviewer, and grants for the read-only SIEM role."""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

from app.db.grants import install as install_grants

revision = "0007"
down_revision = "0006"


def upgrade():
    op.create_table(
        "api_keys",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("name", sa.String(), nullable=False),
        sa.Column("role", sa.String(), nullable=False),
        sa.Column("prefix", sa.String(), nullable=False),
        sa.Column("key_hash", sa.String(), nullable=False, unique=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("last_used_at", sa.DateTime(timezone=True)),
        sa.Column("revoked_at", sa.DateTime(timezone=True)),
        if_not_exists=True,
    )
    op.add_column("ioc_reviews", sa.Column("reviewer", sa.String()), if_not_exists=True)
    install_grants(op.get_bind())


def downgrade():
    op.execute("DROP FUNCTION lookout_grant_readonly(name)")
    op.drop_column("ioc_reviews", "reviewer")
    op.drop_table("api_keys")
