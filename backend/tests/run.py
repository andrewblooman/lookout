"""Run the backend tests: python tests/run.py [unittest args]

- Without LOOKOUT_DB_TESTS only the tests that need no database run (others are skipped).
- With LOOKOUT_DB_TESTS=1 and DATABASE_URL pointing at an empty or existing PostgreSQL
  database, the schema is migrated first and every test runs.
- With LOOKOUT_CI=1 a skipped test fails the run, so CI cannot pass by skipping.
"""
import asyncio
import os
import sys
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
sys.path[:0] = [str(TESTS.parent), str(TESTS)]
# Pure tests import the app, which needs a URL to build its engine. It is never connected to.
os.environ.setdefault("DATABASE_URL", "postgresql+asyncpg://unused:unused@localhost:1/unused")


async def migrate():
    from app.db.migrate import ensure_schema
    from app.db.session import engine
    async with engine.begin() as conn:
        await conn.run_sync(ensure_schema)
    await engine.dispose()


def main() -> int:
    if os.getenv("LOOKOUT_DB_TESTS"):
        asyncio.run(migrate())
    suite = unittest.defaultTestLoader.discover(str(TESTS), top_level_dir=str(TESTS))
    result = unittest.TextTestRunner(verbosity=int(os.getenv("VERBOSITY", "1"))).run(suite)
    if os.getenv("LOOKOUT_CI") and result.skipped:
        print(f"\n{len(result.skipped)} tests were skipped. CI requires every test to run:", file=sys.stderr)
        for test, reason in result.skipped:
            print(f"  {test.id()}: {reason}", file=sys.stderr)
        return 1
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
