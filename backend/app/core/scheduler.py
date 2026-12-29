import logging
import threading
from datetime import datetime, timedelta, timezone

from apscheduler.schedulers.asyncio import AsyncIOScheduler
from redis.exceptions import RedisError
from app.services.cache import cache_get, cache_set
from sqlalchemy import select

logger = logging.getLogger(__name__)
_scheduler = AsyncIOScheduler()
_UNSET = object()
_running_feeds: set = set()
_running_feeds_lock = threading.Lock()


def feed_due(feed, now, attempted=None):
    from app.core.config import settings
    interval = timedelta(hours=max(1, feed.poll_interval_hours))
    # Attempts are recorded after the tick that started them, so an exact comparison
    # would always miss the matching tick and wait for the one after it.
    tolerance = min(interval, timedelta(hours=settings.ingest_interval_hours)) / 2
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


async def run_feed(feed):
    with _running_feeds_lock:
        if feed.id in _running_feeds:
            logger.warning("Feed %s already running, skipping duplicate invocation", feed.name)
            return
        _running_feeds.add(feed.id)
    try:
        try:
            await cache_set(f"feed:attempt:{feed.id}", datetime.now(timezone.utc).isoformat(),
                            ttl=max(1, feed.poll_interval_hours) * 3600)
        except RedisError:
            logger.warning("Could not cache feed attempt")
        from app.services.indicators.quality import RunStats, current_stats
        stats = RunStats()
        reset = current_stats.set(stats)
        try:
            await _dispatch_feed(feed)
        finally:
            current_stats.reset(reset)
        await _record_feed_result(feed.id, last_ingested_at=datetime.now(timezone.utc), last_error=None,
                                  stats=stats.as_dict() if stats.received else None)
    except Exception as exc:
        message = redact(str(exc), feed)
        logger.error("Ingest failed for feed %s: %s", feed.name, message)
        await _record_feed_result(feed.id, last_error=message[:500])
    finally:
        with _running_feeds_lock:
            _running_feeds.discard(feed.id)


async def run_all_feeds(force=False):
    from app.db.session import AsyncSessionLocal
    from app.models import Feed

    async with AsyncSessionLocal() as db:
        result = await db.execute(select(Feed).where(Feed.enabled == True))  # noqa: E712
        feeds = result.scalars().all()

    # These match actors against earlier records, so ATT&CK goes first. Enrichment runs last.
    # Warninglists first: indicator feeds refuse to store anything without them.
    feeds.sort(key=lambda f: {"misp_warninglists": -1, "malpedia": 1, "crowdstrike": 2, "wiz_stix": 3,
                              "first_epss": 4, "osv": 5}.get(f.feed_type, 0))
    for feed in feeds:
        if not force:
            try:
                last = await cache_get(f"feed:attempt:{feed.id}")
            except RedisError:
                last = None
            if not feed_due(feed, datetime.now(timezone.utc), datetime.fromisoformat(last) if last else None):
                continue
        await run_feed(feed)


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
