import json
import os
import unittest
import uuid
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core import auth, scheduler
from app.core.auth import Identity
from app.db.session import engine
from app.models import IOC, Actor, EntityEvidence
from app.models.ioc import IOCSource
from app.services.indicators.quality import qualify
from app.services.ingest import blocklists, default_feeds, licences
from app.services.ingest.fetch import Truncated
from app.services.ingest.registry import FEED_TYPES
from app.services.lifecycle import store_indicators

from support import fixture_lists, with_warninglists

NOW = datetime.now(timezone.utc)


class RegistryTests(unittest.TestCase):
    def test_every_feed_type_has_a_reviewed_licence(self):
        for name, kind in FEED_TYPES.items():
            self.assertIn(kind.licence.status, ("cleared", "assumed", "denied"), name)
            self.assertTrue(kind.licence.terms and kind.licence.note and kind.licence.checked, name)
            if kind.produces == "indicators" and name != "misp_warninglists":
                self.assertTrue(kind.sources, f"{name} must name its indicator sources")

    def test_defaults(self):
        for _, kind, url, hours in default_feeds.DEFAULTS:
            self.assertNotEqual(FEED_TYPES[kind].licence.status, "denied", kind)
            self.assertGreaterEqual(hours, FEED_TYPES[kind].min_interval_hours, kind)
        types = {kind for _, kind, _, _ in default_feeds.DEFAULTS}
        for gone in ("crowdstrike", "urlhaus_iocs", "urlhaus_api", "shodan", "disarm"):
            self.assertNotIn(gone, types)
        self.assertNotIn("http://", " ".join(url for _, _, url, _ in default_feeds.DEFAULTS))

    def test_minimum_interval(self):
        feed = SimpleNamespace(feed_type="spamhaus_drop", poll_interval_hours=1, last_ingested_at=None,
                               last_attempt_at=NOW - timedelta(hours=3))
        self.assertFalse(scheduler.feed_due(feed, NOW))  # Spamhaus: once a day at most
        feed.last_attempt_at = NOW - timedelta(hours=25)
        self.assertTrue(scheduler.feed_due(feed, NOW))

    def test_assumed_sources_are_tagged(self):
        rows = qualify([dict(type="ip", value="45.137.21.9", source="dshield"),
                        dict(type="ip", value="45.137.21.10", source="spamhaus_drop")], fixture_lists())
        self.assertIn("licence:assumed", rows[0]["tags"])
        self.assertNotIn("licence:assumed", rows[1]["tags"])


class EnforcementTests(unittest.IsolatedAsyncioTestCase):
    async def test_denied_feed_is_never_fetched(self):
        feed = SimpleNamespace(id=uuid.uuid4(), name="TF", feed_type="threatfox", api_token_encrypted=None)
        with (patch.object(scheduler, "_dispatch_feed", AsyncMock()) as dispatch,
              patch.object(scheduler, "_record_feed_result", AsyncMock()) as record):
            outcome = await scheduler.run_feed(feed)
        dispatch.assert_not_called()
        self.assertEqual(outcome.status, "failed")
        self.assertIn("licence registry denies", record.await_args.kwargs["last_error"])

    def test_denied_feed_cannot_be_created_or_enabled(self):
        from app.main import app

        async def identify(request, db):
            return Identity("admin", "admin", "key")
        client = TestClient(app)
        with patch.object(auth, "_identify", identify):
            response = client.post("/api/v1/feeds", json=dict(
                name="x", feed_type="crowdstrike", url="https://www.crowdstrike.com/en-us/adversaries/"))
            self.assertEqual(response.status_code, 422)
            self.assertIn("written consent", response.text)
            response = client.post("/api/v1/feeds", json=dict(
                name="x", feed_type="spamhaus_drop", url=blocklists.SPAMHAUS_DROP[0], poll_interval_hours=1))
            self.assertEqual(response.status_code, 422)  # faster than Spamhaus allows


class ParserTests(unittest.TestCase):
    def test_spamhaus(self):
        body = '{"cidr":"45.137.20.0/23","sblid":"SBL1","rir":"ripencc"}\n{"cidr":"2a0b:4340::/32","sblid":"SBL2"}\n'
        meta = '{"type":"metadata","timestamp":1,"records":%d}\n'
        rows = blocklists.parse_spamhaus_drop(body + meta % 2)
        self.assertEqual([(r["type"], r["value"], r["tags"]) for r in rows],
                         [("cidr", "45.137.20.0/23", ["SBL1"]), ("cidr", "2a0b:4340::/32", ["SBL2"])])
        for truncated in (body, body + meta % 3):
            with self.assertRaises(Truncated):
                blocklists.parse_spamhaus_drop(truncated)

    def test_feodo(self):
        rows = blocklists.parse_feodo(json.dumps([{"ip_address": "45.137.21.9", "port": 443, "status": "online",
                                                   "malware": "QakBot", "first_seen": "2026-12-01 10:00:00",
                                                   "last_online": "2026-12-28"}]))
        self.assertEqual((rows[0]["type"], rows[0]["value"], rows[0]["families"], rows[0]["threat_type"]),
                         ("ip:port", "45.137.21.9:443", ["QakBot"], "botnet_cc"))

    def test_sslbl(self):
        body = "# comment\n2026-12-02 10:33:06,50651a66977ae38a8f2c99440d2d80d11f691eb4,PureRAT C&C\n" \
               "2026-12-02 10:11:08,91ad53a1fa3f5f3674d227a2382ed24520a45d77,Malicious SSL certificate\n"
        rows = blocklists.parse_sslbl(body)
        self.assertEqual([(r["type"], r["families"]) for r in rows], [("cert-sha1", ["PureRAT"]), ("cert-sha1", [])])

    def test_botvrij(self):
        rows = blocklists.parse_botvrij("# IOClist\n#\n88.80.150.200 # ip-dst - Water Systems Targeting (480)\n", "ip")
        self.assertEqual((rows[0]["value"], rows[0]["tags"]), ("88.80.150.200", ["Water Systems Targeting (480)"]))

    def test_plain_lists_and_dshield(self):
        rows = blocklists.parse_plain("ip", "attacker")("# header\n45.137.21.9\n\n45.137.21.10 # note\n")
        self.assertEqual([r["value"] for r in rows], ["45.137.21.9", "45.137.21.10"])
        dshield = "#\n#  comments\nStart\tEnd\tNetblock\tAttacks\tName\tCountry\temail\n" \
                  "45.137.21.0\t45.137.21.255\t24\t1200\tEXAMPLE-NET\tNL\tabuse@example.net\n"
        self.assertEqual(blocklists.parse_dshield(dshield)[0]["value"], "45.137.21.0/24")

    def test_misp_event(self):
        event = {"Event": {"info": "Campaign X", "timestamp": "1798000000",
                           "Tag": [{"name": "tlp:white"}, {"name": 'misp-galaxy:malpedia="PlugX"'}],
                           "Attribute": [
                               {"type": "ip-dst", "value": "45.137.21.9", "to_ids": True, "timestamp": "1798000000"},
                               {"type": "domain", "value": "context.example-bad.net", "to_ids": False},
                               {"type": "ip-dst|port", "value": "45.137.21.9|8443", "to_ids": True},
                               {"type": "filename|sha256", "value": "a.exe|" + "ab" * 32, "to_ids": True}],
                           "Object": [{"Attribute": [{"type": "url", "value": "https://e.example-bad.net/x",
                                                      "to_ids": True}]}]}}
        rows = blocklists.parse_misp_event(event)
        self.assertEqual([(r["type"], r["value"]) for r in rows], [
            ("ip", "45.137.21.9"), ("ip:port", "45.137.21.9:8443"), ("hash-sha256", "ab" * 32),
            ("url", "https://e.example-bad.net/x")])
        self.assertEqual((rows[0]["families"], rows[0]["campaigns"]), (["PlugX"], ["Campaign X"]))

    def test_failed_run_stores_nothing(self):
        import asyncio
        stored = AsyncMock()
        response = SimpleNamespace(text='{"cidr":"45.137.20.0/23","sblid":"SBL1"}\n')  # metadata line missing
        with patch.object(blocklists, "fetch", AsyncMock(return_value=response)), \
                patch.object(blocklists, "_store", stored), self.assertRaises(Truncated):
            asyncio.run(blocklists.run_spamhaus_drop(blocklists.SPAMHAUS_DROP[0]))
        stored.assert_not_called()


@unittest.skipUnless(os.getenv("LOOKOUT_DB_TESTS"), "requires initialised PostgreSQL")
class DatabaseTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.conn = await engine.connect()
        self.transaction = await self.conn.begin()
        self.db = AsyncSession(bind=self.conn, join_transaction_mode="create_savepoint", expire_on_commit=False)
        with_warninglists(self)
        self.tag = uuid.uuid4().hex[:10]

    async def asyncTearDown(self):
        await self.db.close()
        await self.transaction.rollback()
        await self.conn.close()
        await engine.dispose()

    async def ioc(self, value):
        return await self.db.scalar(select(IOC).where(IOC.value == value))

    async def test_denied_data_is_purged(self):
        only, shared = f"only-{self.tag}.example-bad.net", f"shared-{self.tag}.example-bad.net"
        await store_indicators(self.db, [dict(type="domain", value=v, source="threatfox", confidence=90)
                                         for v in (only, shared)])
        await store_indicators(self.db, [dict(type="domain", value=shared, source="phishing_database")])
        actor = Actor(id=uuid.uuid4(), name=f"CS only {self.tag}", aliases=[], source="crowdstrike")
        kept = Actor(id=uuid.uuid4(), name=f"Shared {self.tag}", aliases=[], source="mitre_attack")
        self.db.add_all([actor, kept])
        await self.db.flush()
        self.db.add_all([
            EntityEvidence(entity_id=actor.id, kind="actor", details={"crowdstrike": {"name": "x"}}),
            EntityEvidence(entity_id=kept.id, kind="actor", details={
                "crowdstrike": {"name": "y"}, "mitre": {"id": "G0001"},
                "references": [{"url": "https://a", "source": "crowdstrike"}, {"url": "https://b", "source": "mitre"}]}),
        ])
        await self.db.flush()

        actor_id, kept_id = actor.id, kept.id
        await licences.purge_denied(self.db)
        self.db.expire_all()
        self.assertIsNone(await self.ioc(only))
        survivor = await self.ioc(shared)
        self.assertEqual(survivor.source, "phishing_database")
        providers = (await self.db.scalars(select(IOCSource.provider).where(IOCSource.ioc_id == survivor.id))).all()
        self.assertEqual(providers, ["phishing_database"])
        self.assertIsNone(await self.db.get(Actor, actor_id))
        evidence = await self.db.get(EntityEvidence, kept_id)
        self.assertNotIn("crowdstrike", evidence.details)
        self.assertEqual(evidence.details["references"], [{"url": "https://b", "source": "mitre"}])

    async def test_expiry_follows_listing(self):
        from app.services import lookup
        listed, dropped = f"listed-{self.tag}.example-bad.net", f"dropped-{self.tag}.example-bad.net"
        await store_indicators(self.db, [dict(type="domain", value=v, source="phishing_database",
                                              last_seen=NOW - timedelta(days=1)) for v in (listed, dropped)])
        # Both were last listed 100 days ago...
        await self.db.execute(update(IOC).where(IOC.value.in_([listed, dropped]))
                              .values(last_listed_at=NOW - timedelta(days=100)))
        # ...then a successful run lists only one of them again.
        await store_indicators(self.db, [dict(type="domain", value=listed, source="phishing_database")])
        found = await lookup.lookup(self.db, [listed, dropped], include_expired=True)
        self.assertEqual([r["listed"] for r in found["results"]], [True, False])
        self.assertEqual(found["results"][1]["matches"][0]["status"], "expired")

    async def test_assumed_licence_is_reported(self):
        from app.services import lookup
        await store_indicators(self.db, [dict(type="ip", value="45.137.21.77", source="cins_army")])
        result = (await lookup.lookup(self.db, ["45.137.21.77"]))["results"][0]
        self.assertTrue(result["licence_assumed"])
        self.assertEqual(result["matches"][0]["licence"], "assumed")
