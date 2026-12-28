"""Index graph neighbourhoods and article mentions."""
from alembic import op
from app.db.graph_index import KEYS, install

revision = "0006"
down_revision = "0005"


def upgrade():
    install(op.get_bind())


def downgrade():
    for table in KEYS:
        op.execute(f"DROP TRIGGER graph_clear ON {table}")
        op.execute(f"DROP TRIGGER graph_sync ON {table}")
        op.execute(f"DROP FUNCTION graph_sync_{table}()")
    op.execute("DROP FUNCTION graph_clear()")
    op.execute("DROP TABLE graph_edges, graph_names")
    op.execute("DROP FUNCTION graph_key(text,text)")
