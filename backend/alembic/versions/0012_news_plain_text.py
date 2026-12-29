"""Stored news: plain-text titles and summaries, and no non-https links."""
import hashlib

import sqlalchemy as sa
from alembic import op

from app.services.text import plain_text

revision = "0012"
down_revision = "0011"


def upgrade():
    bind = op.get_bind()
    news = sa.table("news", sa.column("id"), sa.column("url"), sa.column("title"), sa.column("summary"))
    for row in bind.execute(sa.select(news.c.id, news.c.url, news.c.title, news.c.summary)).all():
        changes = {}
        title = plain_text(row.title or "", 500)
        if title != row.title:
            changes["title"] = title or row.title
        if row.summary:
            summary = plain_text(row.summary, 2000) or None
            if summary != row.summary:
                changes["summary"] = summary
        if not (row.url or "").startswith("https://") and not (row.url or "").startswith("urn:lookout:"):
            changes["url"] = "urn:lookout:article:" + hashlib.sha256((row.url or str(row.id)).encode()).hexdigest()
        if changes:
            bind.execute(news.update().where(news.c.id == row.id).values(**changes))


def downgrade():
    pass  # the original markup is not kept
