import logging
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from apscheduler.schedulers.asyncio import AsyncIOScheduler
from sqlalchemy import select, text, update

logger = logging.getLogger(__name__)
_scheduler = AsyncIOScheduler()
_UNSET = object()


@dataclass
class FeedOutcome:
    name: str
    status: str  # "ok", "failed" or "skipped" (another process is running it)
    error: str | None = None
    stats: dict | None = None


def feed_due(feed, now, attempted=None):
    from app.core.config import settings
    from app.services.ingest.registry import FEED_TYPES
    kind = FEED_TYPES.get(getattr(feed, "feed_type", None))
    interval = timedelta(hours=max(1, feed.poll_interval_hours, kind.min_interval_hours if kind else 1))
    # Attempts are recorded after the tick that started them, so an exact comparison
    # would always miss the matching tick and wait for the one after it.
    tolerance = min(interval, timedelta(hours=settings.ingest_interval_hours)) / 2
    attempted = attempted or getattr(feed, "last_attempt_at", None)
    last = max((t for t in (attempted, feed.last_ingested_at) if t), default=None)
    return last is None or now - last >= interval - tolerance


def redact(message: str, feed) -> str:
    """Errors can quote the request URL, and some providers take the key in the URL."""
    try:
        token = decrypt_feed_token(feed)
    except Exception:
        return message
    if token:
        from urllib.parse import quote, quote_plus
        for form in sorted({token, quote(token, safe=""), quote(token), quote_plus(token)}, key=len, reverse=True):
            message = message.replace(form, "[redacted]")
    return message


def decrypt_feed_token(feed) -> str | None:
    if not feed.api_token_encrypted:
        return None
    from app.services.token import decrypt_token
    return decrypt_token(feed.api_token_encrypted)


async def _dispatch_feed(feed):
    from app.services.ingest.registry import FEED_TYPES, check_pinned
    from app.services.net import check_url

    kind = FEED_TYPES.get(feed.feed_type)
    if kind is None:
        raise ValueError(f"No ingest handler for feed type: {feed.feed_type}")
    # Rows written before validation existed, or edited in the database, are checked here too.
    check_pinned(feed.feed_type, feed.url, has_token=bool(feed.api_token_encrypted))
    await check_url(feed.url)
    await kind.run(feed, decrypt_feed_token(feed))


async def _record_feed_result(feed_id, *, last_ingested_at=_UNSET, last_error: str | None = None, stats=_UNSET):
    from app.db.session import AsyncSessionLocal
    from app.models import Feed

    async with AsyncSessionLocal() as db:
        result = await db.execute(select(Feed).where(Feed.id == feed_id))
        feed = result.scalar_one_or_none()
        if not feed:
            logger.warning("Feed %s disappeared before status could be updated", feed_id)
            return

        if last_ingested_at is not _UNSET:
            feed.last_ingested_at = last_ingested_at
        if stats is not _UNSET:
            feed.last_run_stats = stats
        feed.last_error = last_error
        await db.commit()


async def run_feed(feed) -> FeedOutcome:
    """Run one feed. A Postgres advisory lock stops two processes (API scheduler, ingest CLI) running it at once."""
    from app.db.session import engine
    from app.models import Feed
    from app.services.indicators.quality import RunStats, current_stats

    from app.services.ingest.registry import FEED_TYPES, licence_of
    if licence_of(feed.feed_type) == "denied":
        kind = FEED_TYPES.get(feed.feed_type)
        message = "Not fetched: the licence registry denies this feed. " + (kind.licence.note if kind else "")
        await _record_feed_result(feed.id, last_error=message[:500])
        return FeedOutcome(feed.name, "failed", error=message)

    async with engine.connect() as lock:
        key = "feed:" + str(feed.id)
        if not await lock.scalar(text("SELECT pg_try_advisory_lock(hashtext(:key))"), {"key": key}):
            logger.warning("Feed %s is already running elsewhere, skipping", feed.name)
            return FeedOutcome(feed.name, "skipped")
        try:
            await lock.execute(update(Feed).where(Feed.id == feed.id).values(last_attempt_at=datetime.now(timezone.utc)))
            await lock.commit()
            stats = RunStats()
            reset = current_stats.set(stats)
            try:
                await _dispatch_feed(feed)
            finally:
                current_stats.reset(reset)
            summary = stats.as_dict() if stats.received else None
            await _record_feed_result(feed.id, last_ingested_at=datetime.now(timezone.utc), last_error=None,
                                      stats=summary)
            return FeedOutcome(feed.name, "ok", stats=summary)
        except Exception as exc:
            message = redact(str(exc), feed) or type(exc).__name__
            logger.error("Ingest failed for feed %s: %s", feed.name, message)
            await _record_feed_result(feed.id, last_error=message[:500])
            return FeedOutcome(feed.name, "failed", error=message)
        finally:
            await lock.execute(text("SELECT pg_advisory_unlock(hashtext(:key))"), {"key": key})
            await lock.commit()


async def run_all_feeds(force=False, names: list[str] | None = None) -> list[FeedOutcome]:
    from app.db.session import AsyncSessionLocal
    from app.models import Feed
    from app.services.ingest.licences import enforce
    from app.services.ingest.registry import licence_of

    await enforce()
    async with AsyncSessionLocal() as db:
        query = select(Feed).where(Feed.name.in_(names)) if names else select(Feed).where(Feed.enabled == True)  # noqa: E712
        feeds = (await db.execute(query)).scalars().all()
    if not names:
        # Denied feeds are never fetched, whatever their switch says. Asked for by name, they report why.
        feeds = [f for f in feeds if licence_of(f.feed_type) != "denied"]

    # Warninglists first: indicator feeds refuse to store anything without them.
    # These match actors against earlier records, so ATT&CK goes first. Enrichment runs last.
    feeds.sort(key=lambda f: {"misp_warninglists": -1, "malpedia": 1, "crowdstrike": 2, "wiz_stix": 3,
                              "first_epss": 4, "osv": 5}.get(f.feed_type, 0))
    outcomes = []
    for feed in feeds:
        if not force and not feed_due(feed, datetime.now(timezone.utc)):
            continue
        outcomes.append(await run_feed(feed))
    return outcomes


def start_scheduler():
    from app.core.config import settings
    _scheduler.add_job(
        run_all_feeds,
        "interval",
        hours=settings.ingest_interval_hours,
        id="ingest_all_feeds",
        replace_existing=True,
    )
    _scheduler.start()
    logger.info("Scheduler started (interval: %dh)", settings.ingest_interval_hours)


def shutdown_scheduler():
    if _scheduler.running:
        _scheduler.shutdown(wait=False)
