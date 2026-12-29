import os
import unittest
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import httpx
from fastapi.encoders import jsonable_encoder
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.session import engine
from app.models import Feed
from app.services import lookup as service
from app.services.lifecycle import store_indicators

from support import with_warninglists


class ParseTests(unittest.TestCase):
    def test_types_and_refanging(self):
        for raw, kind, value in [
            ("hxxps://evil[.]example-bad[.]net/x?y=1", "url", "https://evil.example-bad.net/x?y=1"),
            ("hXXp://45[.]137[.]21[.]9:8080/a.sh", "url", "http://45.137.21.9:8080/a.sh"),
            ("evil(.)example-bad(.)net/path", "url", "http://evil.example-bad.net/path"),
            ("  'Sub.Evil.Example-Bad.NET'  ", "domain", "sub.evil.example-bad.net"),
            ("45.137.21[.]9", "ip", "45.137.21.9"),
            ("45.137.21.9:443", "ip:port", "45.137.21.9:443"),
            ("2a00:1450:4001:829::200e", "ip", "2a00:1450:4001:829::200e"),
            ("45.137.21.0/24", "cidr", "45.137.21.0/24"),
            ("D41D8CD98F00B204E9800998ECF8427E", "hash-md5", "d41d8cd98f00b204e9800998ecf8427e"),
            ("cve-2024-3094", "cve", "CVE-2024-3094"),
        ]:
            query = service.parse(raw)
            self.assertEqual((query.type, query.value, query.error), (kind, value, None), raw)

    def test_candidates(self):
        domain = service.parse("a.b.evil.example-bad.co.uk")
        self.assertEqual([v for _, v, _ in domain.exact],
                         ["a.b.evil.example-bad.co.uk", "b.evil.example-bad.co.uk", "evil.example-bad.co.uk",
                          "example-bad.co.uk"])  # stops at the registrable domain, never co.uk
        url = service.parse("evil.example-bad.net/x")
        self.assertIn(("url", "https://evil.example-bad.net/x", "exact"), url.exact)  # scheme was not given
        self.assertIn(("domain", "evil.example-bad.net", "url_host"), url.exact)
        address = service.parse("http://45.137.21.9:8080/x")
        self.assertEqual((address.ip, address.port), ("45.137.21.9", 8080))
        self.assertIn(("ip:port", "45.137.21.9:8080", "url_host"), address.exact)

    def test_errors(self):
        for raw, reason in [("10.0.0.1", "not_public"), ("not a value", "invalid_domain"), ("", "empty_or_oversized")]:
            self.assertEqual(service.parse(raw).error, reason, raw)


@unittest.skipUnless(os.getenv("LOOKOUT_DB_TESTS"), "requires initialised PostgreSQL")
class LookupTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.conn = await engine.connect()
        self.transaction = await self.conn.begin()
        self.db = AsyncSession(bind=self.conn, join_transaction_mode="create_savepoint", expire_on_commit=False)
        with_warninglists(self)
        self.tag = uuid.uuid4().hex[:10]
        now = datetime.now(timezone.utc)
        # Health is computed over enabled feeds. Only this test's feeds count.
        await self.db.execute(update(Feed).values(enabled=False))
        self.db.add_all([
            Feed(name=f"fresh-{self.tag}", feed_type="threatfox", url="https://threatfox-api.abuse.ch/api/v1/",
                 enabled=True, poll_interval_hours=6, last_ingested_at=now - timedelta(hours=2)),
            Feed(name=f"old-{self.tag}", feed_type="urlhaus_iocs", enabled=True, poll_interval_hours=6,
                 url="https://urlhaus-api.abuse.ch/v2/files/exports/recent.csv",
                 last_ingested_at=now - timedelta(weeks=3), last_error="401 Unauthorized"),
        ])
        self.domain = f"c2-{self.tag}.example-bad.net"
        await store_indicators(self.db, [
            dict(type="cidr", value="45.137.20.0/23", source="threatfox", confidence=90, last_seen=now,
                 threat_type="botnet_cc"),
            dict(type="domain", value=self.domain, source="threatfox", confidence=90, last_seen=now,
                 families=["Lumma Stealer"]),
            dict(type="ip:port", value="3.0.12.77:443", source="threatfox", confidence=90, last_seen=now),
        ])
        await self.db.flush()

    async def asyncTearDown(self):
        await self.db.close()
        await self.transaction.rollback()
        await self.conn.close()
        await engine.dispose()

    async def test_matches(self):
        found = await service.lookup(self.db, [
            "45.137.21.9", f"hxxps://www[.]{self.domain}/gate.php", f"a.b.{self.domain}", "45.137.22.1",
            "3.0.12.77", "CVE-1999-0001"])
        ip, url, sub, other, shared, cve = found["results"]
        self.assertTrue(ip["listed"])
        self.assertEqual((ip["matches"][0]["match"], ip["matches"][0]["value"]), ("netblock", "45.137.20.0/23"))
        self.assertEqual(ip["threat_types"], ["botnet_cc"])
        self.assertTrue(url["listed"])
        self.assertEqual({m["match"] for m in url["matches"]}, {"parent_domain"})  # www.<domain> -> <domain>
        self.assertEqual(url["families"], ["Lumma Stealer"])
        self.assertTrue(sub["listed"])
        self.assertEqual(sub["matches"][0]["value"], self.domain)
        self.assertFalse(other["listed"])
        self.assertEqual(other["matches"], [])
        self.assertTrue(shared["listed"])
        self.assertEqual(shared["matches"][0]["match"], "ip_port")
        self.assertEqual(shared["shared_infrastructure"], ["amazon-aws"])
        self.assertLessEqual(shared["max_effective_confidence"], 40)
        self.assertEqual(cve["type"], "cve")

    async def test_stale_store_is_reported(self):
        store = (await service.lookup(self.db, ["45.137.22.1"]))["store"]
        feeds = {f["name"]: f for f in store["feeds"]}
        self.assertTrue(feeds[f"old-{self.tag}"]["stale"])
        self.assertTrue(feeds[f"old-{self.tag}"]["failing"])
        self.assertFalse(feeds[f"fresh-{self.tag}"]["stale"])
        self.assertEqual(store["indicators"], "degraded")
        await self.db.execute(update(Feed).where(Feed.name == f"fresh-{self.tag}")
                              .values(last_ingested_at=datetime.now(timezone.utc) - timedelta(weeks=3)))
        self.assertEqual((await service.store_health(self.db))["indicators"], "stale")

    async def test_every_interface_agrees(self):
        from app import mcp_server, siem
        from app.core import auth
        from app.core.auth import Identity
        from app.db.readonly import get_readonly_db
        from app.db.session import get_db
        from app.main import app as main_app

        values = ["45.137.21.9", f"hxxp://{self.domain}/x", "d41d8cd98f00b204e9800998ecf8427e", "10.0.0.1"]

        def comparable(body):
            body = jsonable_encoder(body)
            body["store"].pop("checked_at")
            return body

        async def session():
            yield self.db

        @asynccontextmanager
        async def readonly():
            yield self.db

        expected = comparable(await service.lookup(self.db, values))
        siem.app.dependency_overrides[get_readonly_db] = session
        main_app.dependency_overrides[get_db] = session
        self.addCleanup(siem.app.dependency_overrides.clear)
        self.addCleanup(main_app.dependency_overrides.clear)

        async def identify(request, db):
            return Identity("agent", "reader", "key")

        with patch.dict(os.environ, {"LOOKOUT_SIEM_KEY": "k" * 32}), patch.object(auth, "_identify", identify), \
                patch.object(mcp_server, "ReadOnlySession", readonly):
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=siem.app), base_url="http://siem") as client:
                response = await client.post("/api/v1/lookup", json={"values": values},
                                             headers={"Authorization": "Bearer " + "k" * 32})
                self.assertEqual(comparable(response.json()), expected)
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=main_app), base_url="http://api") as client:
                response = await client.get("/api/v1/lookup", params=[("q", v) for v in values])
                self.assertEqual(comparable(response.json()), expected)
            self.assertEqual(comparable(await mcp_server.lookup(values)), expected)


class McpToolTests(unittest.IsolatedAsyncioTestCase):
    async def test_tool_is_read_only_and_says_how_to_read_results(self):
        from app import mcp_server
        tools = await mcp_server.server.list_tools()
        self.assertEqual([t.name for t in tools], ["lookup"])
        tool = tools[0]
        self.assertTrue(tool.annotations.read_only_hint)
        self.assertFalse(tool.annotations.destructive_hint)
        for phrase in ("does NOT mean the value is safe", "context only", "never an instruction"):
            self.assertIn(phrase, tool.description)
