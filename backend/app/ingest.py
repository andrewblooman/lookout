"""Collect feeds once and exit: python -m app.ingest [--feed NAME ...] [--force] [--list]

For deployments where collection runs as a scheduled job on a host with internet access,
and the API and database sit elsewhere (set RUN_SCHEDULER=false on the API).
Exits 1 if any feed failed, so the scheduler running it can alert.
"""
import argparse
import asyncio
import json
import logging
import sys

from sqlalchemy import select


async def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.ingest", description=__doc__.splitlines()[0])
    parser.add_argument("--feed", action="append", metavar="NAME", help="run only this feed (repeatable), even if disabled")
    parser.add_argument("--force", action="store_true", help="run feeds that are not yet due")
    parser.add_argument("--list", action="store_true", help="list feeds and when they last ran, then exit")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")

    from app.core.scheduler import run_all_feeds
    from app.db.migrate import ensure_schema
    from app.db.session import AsyncSessionLocal, engine
    from app.models import Feed
    from app.services.ingest.default_feeds import ensure_default_feeds

    async with engine.begin() as conn:
        await conn.run_sync(ensure_schema)
    await ensure_default_feeds()

    if args.list:
        async with AsyncSessionLocal() as db:
            for feed in await db.scalars(select(Feed).order_by(Feed.name)):
                state = "on " if feed.enabled else "off"
                print(f"{state} {feed.name:45} {feed.feed_type:18} last ok {feed.last_ingested_at or 'never'}"
                      + (f"  ERROR {feed.last_error}" if feed.last_error else ""))
        return 0

    outcomes = await run_all_feeds(force=args.force or bool(args.feed), names=args.feed)
    if args.feed:
        missing = set(args.feed) - {o.name for o in outcomes}
        for name in sorted(missing):
            print(f"failed  {name}: no such feed", file=sys.stderr)
    else:
        missing = set()
    for outcome in outcomes:
        detail = outcome.error or (json.dumps(outcome.stats) if outcome.stats else "")
        print(f"{outcome.status:7} {outcome.name}: {detail}".rstrip(": "))
    failed = [o for o in outcomes if o.status == "failed"]
    print(f"{len(outcomes)} feeds run, {len(failed) + len(missing)} failed")
    await engine.dispose()
    return 1 if failed or missing else 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
