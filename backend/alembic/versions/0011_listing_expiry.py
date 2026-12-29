"""Expiry counts from the last time a feed listed an indicator."""
import sqlalchemy as sa
from alembic import op

revision = "0011"
down_revision = "0010"


def upgrade():
    op.add_column("iocs", sa.Column("last_listed_at", sa.DateTime(timezone=True)))
    # Best available history: when each provider last recorded the indicator.
    op.execute("""UPDATE iocs SET last_listed_at = s.listed
                  FROM (SELECT ioc_id, max(last_recorded) AS listed FROM ioc_sources GROUP BY ioc_id) s
                  WHERE s.ioc_id = iocs.id""")


def downgrade():
    op.drop_column("iocs", "last_listed_at")
