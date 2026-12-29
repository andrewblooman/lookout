"""Netblock indicators: a cidr column with a GiST index for containment lookups."""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0010"
down_revision = "0009"


def upgrade():
    op.add_column("iocs", sa.Column("network", postgresql.CIDR()))
    op.execute("UPDATE iocs SET network = value::cidr WHERE type = 'cidr'")
    op.create_index("ix_iocs_network", "iocs", ["network"], postgresql_using="gist",
                    postgresql_ops={"network": "inet_ops"})


def downgrade():
    op.drop_index("ix_iocs_network", table_name="iocs")
    op.drop_column("iocs", "network")
