"""Add independent CVE enrichment and the organisation profile."""
from alembic import op
import sqlalchemy as sa

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "cve_context",
        sa.Column("cve_id", sa.String(), sa.ForeignKey("cves.cve_id", ondelete="CASCADE"), primary_key=True),
        sa.Column("epss", sa.Float()),
        sa.Column("percentile", sa.Float()),
        sa.Column("score_date", sa.Date()),
        sa.Column("osv_checked", sa.DateTime(timezone=True)),
        sa.Column("osv_found", sa.Boolean()),
        sa.Column("packages", sa.ARRAY(sa.String())),
        sa.Column("terms", sa.ARRAY(sa.String())),
        if_not_exists=True,
    )
    op.create_table(
        "organisation",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("technologies", sa.ARRAY(sa.String()), nullable=False),
        if_not_exists=True,
    )


def downgrade():
    op.drop_table("organisation")
    op.drop_table("cve_context")
