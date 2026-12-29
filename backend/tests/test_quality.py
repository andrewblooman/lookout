"""Indicator qualification. None of these tests need a database."""
import json
import unittest
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import httpx

from app.services import net
from app.services.indicators import warninglists
from app.services.indicators.normalise import Invalid, normalise
from app.services.indicators.quality import RunStats, qualify
from app.services.ingest import alienvault, fetch, urlhaus_api, urlhaus_csv

from support import FIXTURES, fixture_lists

_Client = httpx.AsyncClient


class NormaliseTests(unittest.TestCase):
    def test_valid(self):
        for kind, value, expected in [
            ("ip", " 45.137.21.9 ", "45.137.21.9"),
            ("ip", "2a00:1450:4001:0829:0000:0000:0000:200e", "2a00:1450:4001:829::200e"),
            ("ip", "::ffff:45.137.21.9", "45.137.21.9"),
            ("ip:port", "45.137.21.9:8443", "45.137.21.9:8443"),
            ("ip:port", "[2a00:1450:4001:829::200e]:443", "[2a00:1450:4001:829::200e]:443"),
            ("cidr", "45.137.21.9/24", "45.137.21.0/24"),
            ("domain", "Update-Check.Example-Bad.net.", "update-check.example-bad.net"),
            ("domain", "bücher-shop.de", "xn--bcher-shop-9db.de"),
            ("url", "HTTPS://Evil.Example-Bad.net:443/a?b=1", "https://evil.example-bad.net/a?b=1"),
            ("url", "http://45.137.21.9:8080/x.sh", "http://45.137.21.9:8080/x.sh"),
            ("md5", "D41D8CD98F00B204E9800998ECF8427E", "d41d8cd98f00b204e9800998ecf8427e"),
            ("hash-sha1", "da39a3ee5e6b4b0d3255bfef95601890afd80709", "da39a3ee5e6b4b0d3255bfef95601890afd80709"),
        ]:
            self.assertEqual(normalise(kind, value)[1], expected, value)

    def test_invalid(self):
        for kind, value, reason in [
            ("ip", "10.1.2.3", "not_public"),
            ("ip", "127.0.0.1", "not_public"),
            ("ip", "169.254.169.254", "not_public"),
            ("ip", "100.64.0.1", "not_public"),
            ("ip", "224.0.0.1", "not_public"),
            ("ip", "fe80::1", "not_public"),
            ("ip", "1.2.3", "invalid_ip"),
            ("ip", "01.2.3.4", "invalid_ip"),
            ("ip:port", "45.137.21.9", "invalid_ip:port"),
            ("ip:port", "45.137.21.9:70000", "invalid_ip:port"),
            ("ip:port", "192.168.1.1:80", "not_public"),
            ("cidr", "10.0.0.0/8", "not_public"),
            ("cidr", "45.0.0.0/4", "cidr_too_broad"),
            ("domain", "localhost", "invalid_domain"),
            ("domain", "printer.local", "invalid_domain"),
            ("domain", "bad_-.example.com.", "invalid_domain"),
            ("domain", "-lead.example.com", "invalid_domain"),
            ("domain", "a" * 64 + ".com", "invalid_domain"),
            ("url", "ftp://evil.example-bad.net/", "invalid_url"),
            ("url", "evil.example-bad.net/path", "invalid_url"),
            ("url", "http://10.0.0.1/x", "not_public"),
            ("url", "http://user@evil.example-bad.net/", "invalid_url"),
            ("hash-md5", "d41d8cd98f00b204e9800998ecf8427", "invalid_hash-md5"),
            ("hash-sha256", "zz" * 32, "invalid_hash-sha256"),
            ("email", "a@b.com", "unsupported_type"),
            ("ip", "", "empty_or_oversized"),
        ]:
            with self.assertRaises(Invalid, msg=value) as caught:
                normalise(kind, value)
            self.assertEqual(caught.exception.reason, reason, value)


class WarninglistTests(unittest.TestCase):
    def setUp(self):
        self.lists = fixture_lists()

    def test_matches(self):
        self.assertEqual(self.lists.check("domain", "google.com"), ("tranco10k", None))
        self.assertEqual(self.lists.check("domain", "mail.google.com"), (None, None))  # exact matches only
        self.assertEqual(self.lists.check("ip", "8.8.8.8"), ("public-dns-v4", None))
        self.assertEqual(self.lists.check("ip", "3.0.12.77"), (None, "amazon-aws"))
        self.assertEqual(self.lists.check("ip:port", "3.0.12.77:443"), (None, "amazon-aws"))
        self.assertEqual(self.lists.check("url", "http://104.16.1.1:8080/x"), (None, "cloudflare"))
        # The /32 resolver inside Cloudflare's range is suppressed, not merely shared.
        self.assertEqual(self.lists.check("ip", "1.1.1.1"), ("public-dns-v4", None))
        self.assertEqual(self.lists.check("ip", "45.137.21.9"), (None, None))

    def test_qualify(self):
        rows = [dict(type=t, value=v, source="threatfox", confidence=c) for t, v, c in [
            ("ip", "45.137.21.9", 100), ("ip", "3.0.12.77", 90), ("ip", "8.8.8.8", 100),
            ("domain", "google.com", 100), ("domain", "evil.example-bad.net", None), ("ip", "10.0.0.1", 100)]]
        stats = RunStats()
        kept = {r["value"]: r for r in qualify(rows, self.lists, stats)}
        self.assertEqual(set(kept), {"45.137.21.9", "3.0.12.77", "evil.example-bad.net"})
        self.assertEqual(kept["45.137.21.9"]["confidence"], 80)  # ThreatFox cap
        self.assertEqual(kept["3.0.12.77"]["confidence"], warninglists.SHARED_INFRA_CAP)
        self.assertIn("shared-infra:amazon-aws", kept["3.0.12.77"]["tags"])
        self.assertEqual(kept["evil.example-bad.net"]["confidence"], 50)  # ThreatFox default
        self.assertEqual(stats.as_dict(), {"received": 6, "accepted": 3, "shared_infra": 1, "dropped": {
            "not_public": 1, "warninglist:public-dns-v4": 1, "warninglist:tranco10k": 1}})

    def test_otx_is_capped(self):
        row = dict(type="ip", value="45.137.21.9", source="alienvault_otx", confidence=100)
        self.assertEqual(qualify([row], self.lists)[0]["confidence"], 40)


class FailClosedTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        warninglists.forget()

    async def asyncTearDown(self):
        warninglists.forget()

    async def test_missing_list_stores_nothing(self):
        from app.services.lifecycle import store_indicators
        now = datetime.now(timezone.utc)
        present = [SimpleNamespace(name=n, kind="cidr", entries=["10.0.0.0/8"], fetched_at=now)
                   for n in warninglists.REQUIRED if n != "tranco10k"]
        db = AsyncMock()
        db.scalars.return_value = present
        with self.assertRaisesRegex(warninglists.WarninglistsUnavailable, "missing \\(tranco10k\\)"):
            await store_indicators(db, [dict(type="ip", value="45.137.21.9", source="threatfox")])
        db.execute.assert_not_called()

    async def test_stale_list_stores_nothing(self):
        from app.services.lifecycle import store_indicators
        old = datetime.now(timezone.utc) - timedelta(days=30)
        db = AsyncMock()
        db.scalars.return_value = [SimpleNamespace(name=n, kind="cidr", entries=["10.0.0.0/8"], fetched_at=old)
                                   for n in warninglists.REQUIRED]
        with self.assertRaisesRegex(warninglists.WarninglistsUnavailable, "older than"):
            await store_indicators(db, [dict(type="ip", value="45.137.21.9", source="threatfox")])
        db.execute.assert_not_called()


class FeedFixtureTests(unittest.IsolatedAsyncioTestCase):
    """A provider response goes through the real connector and the real qualification."""

    async def run_feed(self, module, run, body: bytes, content_type="application/json"):
        stats, stored = RunStats(), []
        lists = fixture_lists()

        async def store(_, batch):
            stored.extend(qualify(batch, lists, stats))
            return len(batch)

        transport = httpx.MockTransport(lambda _: httpx.Response(200, content=body, headers={"content-type": content_type}))
        with (patch.object(httpx, "AsyncClient", lambda **_: _Client(transport=transport)),
              patch.object(net, "resolve", AsyncMock(return_value=[ip_address("93.184.216.34")])),
              patch.object(module, "store_indicators", store),
              patch.object(module, "AsyncSessionLocal", return_value=AsyncMock())):
            await run()
        return {r["value"]: r for r in stored}, stats

    async def test_threatfox_fixture(self):
        rows, stats = await self.run_feed(
            urlhaus_api, lambda: urlhaus_api.run_threatfox_ingest(urlhaus_api.THREATFOX, token="k"),
            (FIXTURES / "threatfox_mixed.json").read_bytes())
        self.assertEqual(stats.as_dict(), {"received": 9, "accepted": 4, "shared_infra": 1, "dropped": {
            "invalid_hash-md5": 1, "invalid_hash-sha256": 1, "not_public": 1,
            "warninglist:public-dns-v4": 1, "warninglist:tranco10k": 1}})
        self.assertEqual(set(rows), {"45.137.21.9:8443", "3.0.12.77:443", "update-check.example-bad.net",
                                     "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b856"})
        c2 = rows["45.137.21.9:8443"]
        self.assertEqual((c2["threat_type"], c2["families"], c2["confidence"]), ("botnet_cc", ["Cobalt Strike"], 80))
        self.assertNotIn("Cobalt Strike", c2["tags"])  # context is structured, not flattened into tags
        aws = rows["3.0.12.77:443"]
        self.assertIn("shared-infra:amazon-aws", aws["tags"])
        self.assertEqual(aws["confidence"], warninglists.SHARED_INFRA_CAP)

    async def test_block_page_fails_the_run(self):
        for module, run, content_type in [
            (urlhaus_csv, lambda: urlhaus_csv.run_urlhaus_csv_ingest(urlhaus_csv.EXPORT, token="k"),
             "text/html"),
            (urlhaus_api, lambda: urlhaus_api.run_threatfox_ingest(urlhaus_api.THREATFOX, token="k"), "text/html"),
            # Some proxies even label the block page with the content type that was asked for.
            (urlhaus_csv, lambda: urlhaus_csv.run_urlhaus_csv_ingest(urlhaus_csv.EXPORT, token="k"),
             "text/csv"),
        ]:
            with self.assertRaises(fetch.BlockPage):
                await self.run_feed(module, run, (FIXTURES / "block_page.html").read_bytes(), content_type)

    async def test_truncated_responses_fail(self):
        body = (FIXTURES / "threatfox_mixed.json").read_bytes()
        with self.assertRaises(fetch.Truncated):
            await self.run_feed(urlhaus_api, lambda: urlhaus_api.run_threatfox_ingest(urlhaus_api.THREATFOX, token="k"),
                                body[: len(body) // 2])
        csv_body = b'"1","2026-12-20 10:00:00","https://a.example-bad.net/x","online","","malware_download","elf","l","r"\n' \
                   b'"2","2026-12-20 10:00:00","https://b.example-bad.net/y","onl'
        with self.assertRaises(fetch.Truncated):
            await self.run_feed(urlhaus_csv, lambda: urlhaus_csv.run_urlhaus_csv_ingest(urlhaus_csv.EXPORT, token="k"),
                                csv_body, "text/csv")

    async def test_otx_shares_only_clear_and_green(self):
        indicator = lambda value: {"type": "IPv4", "indicator": value, "created": "2026-12-01T00:00:00"}  # noqa: E731
        body = json.dumps({"results": [
            {"TLP": "white", "adversary": "APT-Example", "malware_families": [{"display_name": "PlugX"}],
             "indicators": [indicator("45.137.21.9")]},
            {"TLP": "green", "indicators": [indicator("45.137.21.10")]},
            {"TLP": "amber", "indicators": [indicator("45.137.21.11")]},
            {"TLP": "red", "indicators": [indicator("45.137.21.12")]},
            {"indicators": [indicator("45.137.21.13")]},
        ]}).encode()
        rows, _ = await self.run_feed(
            alienvault, lambda: alienvault.run_alienvault_ingest("https://otx.alienvault.com", token="x"), body)
        self.assertEqual(set(rows), {"45.137.21.9", "45.137.21.10"})
        first = rows["45.137.21.9"]
        self.assertEqual((first["actors"], first["families"], first["confidence"]), (["APT-Example"], ["PlugX"], 30))
