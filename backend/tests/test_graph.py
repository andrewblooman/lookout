import os
import unittest
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import event
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.graph import get_graph
from app.db.session import engine
from app.models import Actor, Campaign, NewsArticle, Relationship


@unittest.skipUnless(os.getenv("LOOKOUT_DB_TESTS"), "requires initialised PostgreSQL")
class GraphTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.db = AsyncSession(engine, expire_on_commit=False)
        self.addAsyncCleanup(engine.dispose)
        self.addAsyncCleanup(self.db.close)

    async def graph(self, focus=None, q="", days=0):
        await self.db.flush()
        return await get_graph(q=q, focus=focus, days=days, db=self.db)

    async def test_neighbourhood_bounds(self):
        actor = Actor(id=uuid.uuid4(), name=str(uuid.uuid4()))
        self.db.add(actor)
        await self.db.flush()
        prefix = str(uuid.uuid4())
        self.db.add_all(
            [
                Campaign(
                    name=f"{prefix}-{i}",
                    actor_id=actor.id,
                    target_regions=["Test"] if not i else [],
                )
                for i in range(250)
            ]
        )
        await self.db.flush()
        counts = []

        def record(conn, cursor, statement, parameters, context, many):
            if statement.lstrip().startswith(("SELECT", "WITH")):
                counts.append(cursor.rowcount)

        event.listen(engine.sync_engine, "after_cursor_execute", record)
        try:
            for result in (
                await self.graph(actor.id),
                await self.graph(q=actor.name),
            ):
                self.assertEqual(len(result.edges), 100)
                self.assertTrue(result.truncated)
            search = await self.graph(q=prefix)
            self.assertTrue(search.truncated)
            self.assertEqual(sum(n.type == "campaign" for n in search.nodes), 30)
            self.assertIn(101, counts)
            self.assertLessEqual(max(counts), 101)
        finally:
            event.remove(engine.sync_engine, "after_cursor_execute", record)
        overview = await self.graph()
        self.assertEqual(len(overview.edges), 100)
        self.assertTrue(overview.truncated)
        self.assertIn("targets", {e.type for e in overview.edges})

    async def test_mentions_resolve_after_ingest_and_reject_ambiguity(self):
        alias = str(uuid.uuid4())
        article = NewsArticle(
            title=alias,
            url=f"https://example.org/{alias}",
            extracted_actors=[alias.upper(), alias],
        )
        self.db.add(article)
        await self.db.flush()
        actor = Actor(id=uuid.uuid4(), name="Example", aliases=[alias])
        self.db.add(actor)
        self.assertEqual(len((await self.graph(actor.id)).edges), 1)
        other = Actor(name="Other", aliases=[alias])
        self.db.add(other)
        self.assertFalse((await self.graph(actor.id)).edges)
        self.assertFalse((await self.graph(article.id)).edges)
        other.aliases = []
        old = datetime.now(timezone.utc) - timedelta(days=5)
        self.db.add(
            Relationship(
                source_id=article.id,
                target_id=actor.id,
                source_type="article",
                target_type="actor",
                relationship_type="mentions",
                confidence=93,
                created_at=old,
            )
        )
        self.assertEqual(
            [e.confidence for e in (await self.graph(actor.id)).edges], [93]
        )
        self.assertEqual(
            [e.evidence for e in (await self.graph(actor.id, days=1)).edges],
            [article.url],
        )
        article.published_at = old
        self.assertFalse((await self.graph(actor.id, days=1)).edges)
        await self.db.delete(article)
        self.assertFalse((await self.graph(actor.id)).edges)

    async def test_facet_focus_and_report_references(self):
        from app.models import CVE, Report
        from app.models.cve import CVEContext

        code = "CVE-2026-000111"
        vuln = CVE(id=uuid.uuid4(), cve_id=code)
        self.db.add(vuln)
        await self.db.flush()
        pkg = str(uuid.uuid4())
        self.db.add_all(
            [
                CVEContext(
                    cve_id=code, packages=[pkg], osv_checked=datetime.now(timezone.utc)
                ),
                Report(title="Test", cve_ids=["invalid", str(vuln.id)]),
            ]
        )
        result = await self.graph(vuln.id, days=1)
        self.assertEqual(
            {e.type for e in result.edges}, {"references", "affects_package"}
        )
        facet = uuid.uuid5(uuid.NAMESPACE_URL, f"lookout/package/{pkg}")
        self.assertEqual(
            [e.source for e in (await self.graph(facet)).edges], [str(vuln.id)]
        )
