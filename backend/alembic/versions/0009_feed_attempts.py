"""Feed attempt times live with the feed instead of in Redis."""
import sqlalchemy as sa
from alembic import op

revision = "0009"
down_revision = "0008"


def upgrade():
    op.add_column("feeds", sa.Column("last_attempt_at", sa.DateTime(timezone=True)))


def downgrade():
    op.drop_column("feeds", "last_attempt_at")
