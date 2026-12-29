import os
import re
import unittest
import uuid
from ipaddress import ip_address
from unittest.mock import AsyncMock, patch

import httpx
from fastapi.testclient import TestClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core import auth
from app.core.auth import Identity
from app.db.session import engine
from app.main import app
from app.services import net, token
from app.services.ingest import fetch, registry, shodan_feed

PUBLIC = [ip_address("93.184.216.34")]


def resolving(mapping):
    """Patch DNS: host -> addresses. Unknown hosts resolve to a public address."""
    async def resolve(host):
        return [ip_address(a) for a in mapping[host]] if host in mapping else PUBLIC
    return patch.object(net, "resolve", resolve)


def as_role(role):
    async def identify(request, db):
        return Identity("tester", role, "key") if role else None
    return patch.object(auth, "_identify", identify)


def _write_routes():
    for path, operations in app.openapi()["paths"].items():
        for method in operations.keys() - {"get", "head", "options"}:
            yield method.upper(), re.sub(r"\{[^}]+\}", str(uuid.uuid4()), path)


class AccessTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)

    def test_every_write_route_needs_a_key(self):
        routes = list(_write_routes())
        self.assertGreaterEqual(len(routes), 11)
        for method, path in routes:
            self.assertEqual(self.client.request(method, path, json={}).status_code, 401, f"{method} {path}")

    def test_reader_cannot_write(self):
        with as_role("reader"):
            for method, path in _write_routes():
                self.assertEqual(self.client.request(method, path, json={}).status_code, 403, f"{method} {path}")

    def test_analyst_cannot_manage_feeds(self):
        with as_role("analyst"):
            self.assertEqual(self.client.post("/api/v1/ingest/trigger").status_code, 403)
            self.assertEqual(self.client.put("/api/v1/organisation", json={}).status_code, 403)

    def test_reads_need_a_key_unless_public(self):
        self.assertEqual(self.client.get("/api/v1/feeds/types").status_code, 401)
        with patch.object(auth.settings, "lookout_public_reads", True):
            self.assertEqual(self.client.get("/api/v1/feeds/types").status_code, 200)
        self.assertEqual(self.client.get("/health").status_code, 200)

    def test_sso_header_only_from_trusted_proxy(self):
        headers = {"X-Forwarded-User": "alice", "X-Forwarded-Groups": "ti-admins"}
        with (patch.object(auth.settings, "trusted_proxy_ips", "10.0.0.5"),
              patch.object(auth.settings, "sso_role_groups", "admin=ti-admins")):
            direct = TestClient(app, client=("203.0.113.9", 5000))
            self.assertEqual(direct.get("/api/v1/feeds/types", headers=headers).status_code, 401)
            proxied = TestClient(app, client=("10.0.0.5", 5000))
            self.assertEqual(proxied.get("/api/v1/feeds/types", headers=headers).status_code, 200)
            self.assertEqual(proxied.get("/api/v1/feeds/types").status_code, 401)

    def test_sso_roles(self):
        with patch.object(auth.settings, "sso_role_groups", "admin=ops|sec,analyst=ti"):
            self.assertEqual(auth.sso_role({"ti"}), "analyst")
            self.assertEqual(auth.sso_role({"ti", "sec"}), "admin")
            self.assertEqual(auth.sso_role({"other"}), "reader")

    def test_feed_validation(self):
        with as_role("admin"), resolving({"intranet.example": ["10.1.2.3"]}):
            def create(**fields):
                body = dict(name="x", feed_type="rss", url="https://news.example/feed") | fields
                return self.client.post("/api/v1/feeds", json=body)
            for url in ("http://news.example/feed", "https://127.0.0.1/feed", "https://169.254.169.254/latest",
                        "https://10.0.0.5/feed", "https://[::1]/feed", "https://intranet.example/feed",
                        "https://user:pw@news.example/feed", "https://localhost/feed"):
                self.assertEqual(create(url=url).status_code, 422, url)
            self.assertEqual(create(feed_type="bogus").status_code, 422)
            self.assertEqual(create(feed_type="shodan", url="https://evil.example/", api_token="k").status_code, 422)
            self.assertEqual(create(api_token="k").status_code, 422)  # rss feeds take no token

    def test_token_feeds_are_pinned(self):
        for feed_type, kind in registry.FEED_TYPES.items():
            if kind.token:
                self.assertTrue(kind.urls or kind.hosts, feed_type)
                with self.assertRaises(net.UnsafeURL):
                    registry.check_pinned(feed_type, "https://evil.example/api", has_token=True)


class FetchTests(unittest.IsolatedAsyncioTestCase):
    async def fetch(self, handler, url="https://feed.example/data", **kwargs):
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await fetch.fetch(client, url, **kwargs)

    async def test_redirect_targets_are_checked(self):
        for location in ("http://feed.example/x", "https://127.0.0.1/x", "https://169.254.169.254/latest/meta-data",
                         "https://intranet.example/x"):
            seen = []

            def handler(request):
                seen.append(request.url.host)
                return httpx.Response(302, headers={"Location": location})
            with resolving({"intranet.example": ["192.168.1.10"]}), self.assertRaises(net.UnsafeURL):
                await self.fetch(handler)
            self.assertEqual(seen, ["feed.example"], location)

    async def test_credentials_stay_with_the_requested_host(self):
        seen = []

        def handler(request):
            seen.append((request.url.host, request.headers.get("auth-key"), request.url.params.get("key")))
            if request.url.host == "feed.example":
                return httpx.Response(302, headers={"Location": "https://cdn.example/file"})
            return httpx.Response(200, text="ok")
        with resolving({}):
            resp = await self.fetch(handler, headers={"Auth-Key": "secret"}, params={"key": "secret"})
        self.assertEqual(resp.text, "ok")
        self.assertEqual(seen, [("feed.example", "secret", "secret"), ("cdn.example", None, None)])

    async def test_size_limit(self):
        with resolving({}), self.assertRaises(fetch.ResponseTooLarge):
            await self.fetch(lambda _: httpx.Response(200, content=b"x" * 2048), max_bytes=1024)

    async def test_unresolvable_host_allowed_only_behind_proxy(self):
        async def fail(host):
            raise OSError("no such host")
        with patch.object(net, "resolve", fail):
            with patch.dict(os.environ, {}, clear=True), self.assertRaises(net.UnsafeURL):
                await net.check_url("https://feed.example/")
            with patch.dict(os.environ, {"HTTPS_PROXY": "http://proxy.corp:8080"}, clear=True):
                await net.check_url("https://feed.example/")
                with self.assertRaises(net.UnsafeURL):
                    await net.check_url("https://10.0.0.1/")

    async def test_shodan_key_never_leaves_shodan(self):
        sent = AsyncMock()
        with patch.object(shodan_feed, "fetch", sent), self.assertRaises(ValueError):
            await shodan_feed.run_shodan_ingest("https://evil.example/shodan/host/search", token="k")
        sent.assert_not_called()


class TokenTests(unittest.TestCase):
    def test_no_key_no_storage(self):
        with patch.object(token.settings, "feed_secret_key", ""):
            with self.assertRaises(token.TokenKeyMissing):
                token.encrypt_token("secret")

    def test_round_trip(self):
        from cryptography.fernet import Fernet
        with patch.object(token.settings, "feed_secret_key", Fernet.generate_key().decode()):
            self.assertEqual(token.decrypt_token(token.encrypt_token("secret")), "secret")


@unittest.skipUnless(os.getenv("LOOKOUT_DB_TESTS"), "requires initialised PostgreSQL")
class KeyStoreTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.connection = await engine.connect()
        self.transaction = await self.connection.begin()
        self.db = AsyncSession(bind=self.connection, join_transaction_mode="create_savepoint", expire_on_commit=False)

    async def asyncTearDown(self):
        await self.db.close()
        await self.transaction.rollback()
        await self.connection.close()

    async def test_key_lookup_and_revocation(self):
        from datetime import datetime, timezone
        from types import SimpleNamespace
        from app.models import ApiKey
        key = auth.new_key()
        row = ApiKey(name="alice", role="analyst", prefix=key[:8], key_hash=auth.hash_key(key))
        self.db.add(row)
        await self.db.flush()

        def request(credential):
            return SimpleNamespace(headers={"authorization": f"Bearer {credential}"}, client=None)
        self.assertEqual(await auth._identify(request(key), self.db), Identity("alice", "analyst", "key"))
        self.assertIsNone(await auth._identify(request(auth.new_key()), self.db))
        row.revoked_at = datetime.now(timezone.utc)
        await self.db.flush()
        self.assertIsNone(await auth._identify(request(key), self.db))


class RedactionTests(unittest.TestCase):
    def test_keys_are_removed_from_errors(self):
        from types import SimpleNamespace
        from app.core import scheduler
        from app.services.ingest import urlhaus_csv
        key = "a/b+c d"
        shodan = httpx.URL(shodan_feed.API_URL, params={"key": key, "query": "tag:c2"})
        message = f"Client error '401' for url '{urlhaus_csv.export_url(key)}' and {shodan}"
        with patch.object(scheduler, "decrypt_feed_token", return_value=key):
            cleaned = scheduler.redact(message, SimpleNamespace(api_token_encrypted="x"))
        self.assertEqual(cleaned.count("[redacted]"), 2, cleaned)
        self.assertNotIn("a%2F", cleaned)
        self.assertNotIn("b+c", cleaned)
