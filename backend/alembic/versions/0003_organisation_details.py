"""Store organisation context separately from exact package names."""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table("organisation_details", sa.Column("id", sa.Integer, primary_key=True),
                    sa.Column("details", JSONB, nullable=False), if_not_exists=True)


def downgrade():
    op.drop_table("organisation_details")
