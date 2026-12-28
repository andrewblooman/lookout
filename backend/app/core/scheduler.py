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


def decrypt_feed_token(feed) -> str | None:
    if not feed.api_token_encrypted:
        return None
    from app.services.token import decrypt_token
    return decrypt_token(feed.api_token_encrypted)


async def _dispatch_feed(feed):
    from app.services.ingest.context import run_epss, run_osv
    from app.services.ingest.cisa import run_cisa_ingest
    from app.services.ingest.news_rss import run_rss_ingest
    from app.services.ingest.urlhaus_csv import run_urlhaus_csv_ingest
    from app.services.ingest.urlhaus_api import run_urlhaus_api_ingest, run_threatfox_ingest
    from app.services.ingest.mitre_attack import run_mitre_attack_ingest
    from app.services.ingest.nvd_cve import run_nvd_cve_ingest
    from app.services.ingest.abuseipdb import run_abuseipdb_ingest
    from app.services.ingest.alienvault import run_alienvault_ingest
    from app.services.ingest.shodan_feed import run_shodan_ingest
    from app.services.ingest.malpedia import run_malpedia_ingest
    from app.services.ingest.crowdstrike import run_crowdstrike_ingest
    from app.services.ingest.stix_generic import run_stix_generic_ingest
    from app.services.ingest.apt_campaigns import run_apt_campaigns_ingest

    if feed.feed_type == "cisa_kev":
        await run_cisa_ingest(feed.url)
    elif feed.feed_type == "first_epss":
        await run_epss(feed.url)
    elif feed.feed_type == "osv":
        await run_osv(feed.url)
    elif feed.feed_type == "rss":
        await run_rss_ingest(feed.url, feed.name)
    elif feed.feed_type == "urlhaus_iocs":
        await run_urlhaus_csv_ingest(feed.url)
    elif feed.feed_type == "threatfox":
        await run_threatfox_ingest(feed.url, token=decrypt_feed_token(feed))
    elif feed.feed_type == "urlhaus_api":
        await run_urlhaus_api_ingest(feed.url, token=decrypt_feed_token(feed))
    elif feed.feed_type == "mitre_attack":
        await run_mitre_attack_ingest(feed.url)
    elif feed.feed_type == "nvd_cve":
        await run_nvd_cve_ingest(feed.url, token=decrypt_feed_token(feed))
    elif feed.feed_type == "abuseipdb":
        await run_abuseipdb_ingest(feed.url, token=decrypt_feed_token(feed))
    elif feed.feed_type == "alienvault_otx":
        await run_alienvault_ingest(feed.url, token=decrypt_feed_token(feed), since=feed.last_ingested_at)
    elif feed.feed_type == "shodan":
        await run_shodan_ingest(feed.url, token=decrypt_feed_token(feed))
    elif feed.feed_type == "malpedia":
        await run_malpedia_ingest(feed.url, token=decrypt_feed_token(feed))
    elif feed.feed_type == "crowdstrike":
        await run_crowdstrike_ingest(feed.url)
    elif feed.feed_type == "wiz_stix":
        await run_stix_generic_ingest(feed.url, source_name="wiz", token=decrypt_feed_token(feed))
    elif feed.feed_type == "apt_campaigns":
        await run_apt_campaigns_ingest(feed.url, token=decrypt_feed_token(feed))
    else:
        raise ValueError(f"No ingest handler for feed type: {feed.feed_type}")


async def _record_feed_result(feed_id, *, last_ingested_at=_UNSET, last_error: str | None = None):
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
        await _dispatch_feed(feed)
        await _record_feed_result(feed.id, last_ingested_at=datetime.now(timezone.utc), last_error=None)
    except Exception as exc:
        logger.error("Ingest failed for feed %s: %s", feed.name, exc)
        await _record_feed_result(feed.id, last_error=str(exc)[:500])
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
    feeds.sort(key=lambda f: {"malpedia": 1, "crowdstrike": 2, "wiz_stix": 3, "first_epss": 4, "osv": 5}.get(f.feed_type, 0))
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
