import os
import unittest
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession
from app.api.v1.graph import get_graph
from app.api.v1.iocs import history, Review, review
from app.core.auth import Identity
from app.db.session import engine
from app.models import IOC
from app.services.geography import address, country
from app.services.lifecycle import store_indicators, provider

from support import with_warninglists


class GeographyTests(unittest.TestCase):
    def test_normalisation(self):
        self.assertEqual(country("Russia"), country("RU"))
        self.assertEqual(country("North Korea").alpha_2, "KP")
        self.assertIsNone(country("Europe"))
        self.assertIsNone(country(None))

    def test_addresses(self):
        self.assertIsNone(address("192.168.1.1:443", "ip:port"))
        self.assertIsNone(address("bad", "ip"))
        self.assertEqual(address("[2606:4700:4700::1111]:443", "ip:port"), "2606:4700:4700::1111")

    def test_related_feeds(self):
        self.assertEqual(provider("urlhaus"), provider("urlhaus_urls"))


@unittest.skipUnless(os.getenv("LOOKOUT_DB_TESTS"), "requires initialised PostgreSQL")
class DatabaseTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.conn = await engine.connect()
        self.transaction = await self.conn.begin()
        self.db = AsyncSession(bind=self.conn, join_transaction_mode="create_savepoint", expire_on_commit=False)
        with_warninglists(self)

    async def asyncTearDown(self):
        await self.db.close()
        await self.transaction.rollback()
        await self.conn.close()
        await engine.dispose()

    async def test_lifecycle(self):
        value = str(uuid.uuid4()) + ".lookout-test.net"
        data = dict(type="domain", value=value, source="one", confidence=80)
        now = datetime.now(timezone.utc)
        for age, expected in [(100, "expired"), (80, "aging"), (1, "active")]:
            await store_indicators(self.db, [dict(data, last_seen=now - timedelta(days=age))])
            uid = await self.db.scalar(select(IOC.id).where(IOC.value == value))
            # Expiry counts from the last listing. Pretend this feed last listed it `age` days ago.
            await self.db.execute(update(IOC).where(IOC.id == uid).values(last_listed_at=now - timedelta(days=age)))
            item = (await history(uid, self.db))["ioc"]
            self.assertEqual(item.status, expected)
            if age == 100:
                self.assertEqual(item.effective_confidence, 0)
            if age == 80:
                self.assertTrue(0 < item.effective_confidence < 80)
        for decision in ["false_positive", "allowlisted", "retired", "automatic"]:
            await review(uid, Review(decision=decision, reason="test"), self.db, Identity("alice", "analyst", "key"))
            await store_indicators(self.db, [dict(data, source="two", last_seen=now)])
            record = await history(uid, self.db)
            self.assertEqual(record["ioc"].status, "active" if decision == "automatic" else decision)
            self.assertEqual(record["ioc"].sources, ["one", "two"])
        self.assertEqual(len(record["reviews"]), 4)
        self.assertEqual({r.reviewer for r in record["reviews"]}, {"alice"})

    async def test_context_and_search(self):
        from sqlalchemy import text
        from app.api.v1.iocs import list_iocs
        name = f"{uuid.uuid4().hex[:12]}_x.lookout-test.net"
        await store_indicators(self.db, [dict(type="domain", value=name, source="threatfox", confidence=90,
                                              threat_type="botnet_cc", families=["Lumma Stealer"], tags=["t"])])
        await store_indicators(self.db, [dict(type="domain", value=name, source="alienvault_otx",
                                              actors=["APT-Example"], families=["LummaC2"])])
        found = await list_iocs(skip=0, limit=20, type=None, state=None, corroborated=False, min_confidence=0,
                                q=name[:14], actor_id=None, campaign_id=None, db=self.db)
        item = next(i for i in found.items if i.value == name)
        self.assertEqual((item.threat_types, item.families, item.actors),
                         (["botnet_cc"], ["Lumma Stealer", "LummaC2"], ["APT-Example"]))
        # LIKE wildcards in the search are literal: "_" matches only an underscore.
        wild = await list_iocs(skip=0, limit=20, type=None, state=None, corroborated=False, min_confidence=0,
                               q=name[:12] + "%", actor_id=None, campaign_id=None, db=self.db)
        self.assertEqual(wild.total, 0)
        await self.db.execute(text("SET LOCAL enable_seqscan = off"))
        plan = "\n".join(r[0] for r in await self.db.execute(
            text("EXPLAIN SELECT id FROM iocs WHERE value ILIKE '%lookout-test%'")))
        self.assertIn("ix_iocs_value_trgm", plan)

    async def test_graph(self):
        graph = await get_graph(q="", focus=None, days=0, db=self.db)
        ids = {n.id for n in graph.nodes}
        self.assertTrue(all(e.source in ids and e.target in ids and e.evidence for e in graph.edges))
        if graph.edges:
            uid = graph.edges[0].source
            sub = await get_graph(q="", focus=uuid.UUID(uid), days=0, db=self.db)
            self.assertTrue(sub.edges)
            self.assertTrue(all(uid in (e.source, e.target) for e in sub.edges))


class FeedTimingTests(unittest.TestCase):
    def test_automatic_refresh_waits_after_success_or_attempt(self):
        from types import SimpleNamespace
        from app.core.scheduler import feed_due
        feed = SimpleNamespace(last_ingested_at=None, poll_interval_hours=24)
        now = datetime.now(timezone.utc)
        self.assertTrue(feed_due(feed, now))
        self.assertFalse(feed_due(feed, now, now - timedelta(minutes=5)))
        feed.last_ingested_at = now - timedelta(hours=6)
        self.assertFalse(feed_due(feed, now))
        self.assertTrue(feed_due(feed, now + timedelta(hours=18)))
