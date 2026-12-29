"""Running without Docker or Redis, migrations, and the ingest CLI."""
import os
import unittest
import uuid
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

from sqlalchemy import text

from app import ingest
from app.core import scheduler
from app.db.session import engine
from app.services import cache


class CacheTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        cache._memory.clear()
        self.addCleanup(cache._memory.clear)

    async def test_memory_without_redis(self):
        with patch.object(cache.settings, "redis_url", ""), patch.object(cache, "_redis", None):
            await cache.cache_set("k", {"a": 1}, ttl=60)
            self.assertEqual(await cache.cache_get("k"), {"a": 1})
            await cache.cache_set("old", 1, ttl=-1)
            self.assertIsNone(await cache.cache_get("old"))
            await cache.cache_delete("k")
            self.assertIsNone(await cache.cache_get("k"))

    async def test_memory_when_redis_is_down(self):
        from redis.exceptions import ConnectionError
        broken = AsyncMock()
        broken.get.side_effect = broken.set.side_effect = ConnectionError("refused")
        with patch.object(cache.settings, "redis_url", "redis://down:6379/0"), patch.object(cache, "_redis", broken):
            await cache.cache_set("k", [1, 2], ttl=60)
            self.assertEqual(await cache.cache_get("k"), [1, 2])
            # Redis is not tried again until the back-off passes.
            self.assertIsNone(cache.get_redis())
            self.assertEqual(broken.set.await_count, 1)
        cache._down_until = 0.0

    @unittest.skipUnless(os.getenv("REDIS_URL"), "requires Redis")
    async def test_redis(self):
        with patch.object(cache.settings, "redis_url", os.environ["REDIS_URL"]), patch.object(cache, "_redis", None):
            key = f"test:{uuid.uuid4()}"
            await cache.cache_set(key, {"a": 1}, ttl=30)
            self.assertEqual(await cache.cache_get(key), {"a": 1})
            self.assertNotIn(key, cache._memory)
            await cache.cache_delete(key)
            await cache.get_redis().aclose()


class ScheduleTests(unittest.TestCase):
    def test_attempt_time_comes_from_the_feed(self):
        now = datetime.now(timezone.utc)
        feed = SimpleNamespace(poll_interval_hours=24, last_ingested_at=None, last_attempt_at=now - timedelta(hours=2))
        self.assertFalse(scheduler.feed_due(feed, now))
        feed.last_attempt_at = now - timedelta(hours=30)
        self.assertTrue(scheduler.feed_due(feed, now))


class IngestCliTests(unittest.IsolatedAsyncioTestCase):
    async def run_cli(self, outcomes, argv):
        fake = MagicMock()
        fake.begin.return_value.__aenter__.return_value.run_sync = AsyncMock()
        fake.dispose = AsyncMock()
        with (patch("app.db.session.engine", fake),
              patch("app.services.ingest.default_feeds.ensure_default_feeds", AsyncMock()),
              patch.object(scheduler, "run_all_feeds", AsyncMock(return_value=outcomes)) as run):
            code = await ingest.main(argv)
        return code, run

    async def test_exit_code(self):
        ok = scheduler.FeedOutcome("A", "ok", stats={"received": 1})
        bad = scheduler.FeedOutcome("B", "failed", error="410 Gone")
        self.assertEqual((await self.run_cli([ok], []))[0], 0)
        self.assertEqual((await self.run_cli([ok, bad], []))[0], 1)
        code, run = await self.run_cli([ok], ["--feed", "A", "--feed", "Missing"])
        self.assertEqual(code, 1)
        run.assert_awaited_once_with(force=True, names=["A", "Missing"])


@unittest.skipUnless(os.getenv("LOOKOUT_DB_TESTS"), "requires initialised PostgreSQL")
class DatabaseTests(unittest.IsolatedAsyncioTestCase):
    async def asyncTearDown(self):
        await engine.dispose()

    async def test_schema_matches_models(self):
        from app.db.migrate import differences
        async with engine.connect() as conn:
            self.assertEqual(await conn.run_sync(differences), [])
            version = (await conn.execute(text("SELECT version_num FROM alembic_version"))).scalar()
        from alembic.script import ScriptDirectory
        from app.db.migrate import alembic_config
        self.assertEqual(version, ScriptDirectory.from_config(alembic_config()).get_current_head())

    async def test_one_run_per_feed_across_processes(self):
        feed = SimpleNamespace(id=uuid.uuid4(), name="locked", feed_type="spamhaus_drop", api_token_encrypted=None)
        async with engine.connect() as other:
            await other.execute(text("SELECT pg_advisory_lock(hashtext(:k))"), {"k": f"feed:{feed.id}"})
            with patch.object(scheduler, "_dispatch_feed", AsyncMock()) as dispatch:
                outcome = await scheduler.run_feed(feed)
            self.assertEqual(outcome.status, "skipped")
            dispatch.assert_not_called()
            await other.execute(text("SELECT pg_advisory_unlock_all()"))

    async def test_read_only_role(self):
        """The SIEM role can read indicators but not tokens or keys, and cannot write."""
        from sqlalchemy.exc import DBAPIError
        role = f"siem_test_{uuid.uuid4().hex[:8]}"
        async with engine.connect() as conn:
            await conn.execute(text(f"CREATE ROLE {role}"))
            await conn.execute(text(f"GRANT USAGE ON SCHEMA public TO {role}"))
            await conn.execute(text("SELECT lookout_grant_readonly(:r)"), {"r": role})
            await conn.commit()
            try:
                for statement, allowed in [
                    ("SELECT count(*) FROM iocs", True),
                    ("SELECT name, last_error FROM feeds", True),
                    ("SELECT api_token_encrypted FROM feeds", False),
                    ("SELECT key_hash FROM api_keys", False),
                    ("DELETE FROM iocs", False),
                    ("UPDATE feeds SET enabled = false", False),
                ]:
                    await conn.execute(text(f"SET ROLE {role}"))
                    try:
                        await conn.execute(text(statement))
                        succeeded = True
                    except DBAPIError:
                        succeeded = False
                    await conn.rollback()
                    self.assertEqual(succeeded, allowed, statement)
            finally:
                await conn.rollback()
                await conn.execute(text("RESET ROLE"))
                await conn.execute(text(f"REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {role}"))
                await conn.execute(text(f"REVOKE ALL ON SCHEMA public FROM {role}"))
                await conn.execute(text(f"DROP ROLE {role}"))
                await conn.commit()
