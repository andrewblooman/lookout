"""Ingests security news from RSS feeds.

Feed documents are untrusted. Before parsing, anything with a DOCTYPE or entity declaration
is refused, which rules out entity-expansion and external-entity tricks. Titles and summaries
are stored as plain text. An article keeps its link only if it is https on the publisher's
own site, so a feed cannot plant links to elsewhere.
"""
import calendar
import hashlib
import logging
import re
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

import feedparser
import httpx
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert

from app.db.session import AsyncSessionLocal
from app.models import Actor, Malware, NewsArticle
from app.services.indicators.normalise import registrable
from app.services.ingest.fetch import BadResponse, fetch, fetch_client
from app.services.news_actors import find_actors, name_index
from app.services.text import plain_text

logger = logging.getLogger(__name__)

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
_DECLARATIONS = re.compile(rb"<!\s*(DOCTYPE|ENTITY)", re.IGNORECASE)
# Feeds served from another domain than the articles they announce.
PUBLISHER_DOMAINS = {
    "https://feeds.feedburner.com/TheHackersNews": ("thehackernews.com",),
}


def _extract_cves(text: str) -> list[str]:
    return sorted({m.upper() for m in _CVE_RE.findall(text)})


def check_document(content: bytes) -> None:
    if _DECLARATIONS.search(content):
        raise BadResponse("Feed document declares a DOCTYPE or entities, which are not accepted")


def publisher_domains(feed_url: str) -> set[str]:
    own = registrable(httpx.URL(feed_url).host)
    return {d for d in (own, *PUBLISHER_DOMAINS.get(feed_url, ())) if d}


def safe_link(link: str, domains: set[str]) -> str | None:
    """The article link if it is https on the publisher's own site, else None."""
    try:
        parsed = httpx.URL(link.strip())
    except (httpx.InvalidURL, TypeError):
        return None
    if parsed.scheme != "https" or parsed.userinfo or not parsed.host or registrable(parsed.host) not in domains:
        return None
    return str(parsed)


def _parse_date(entry) -> datetime | None:
    for attr in ("published_parsed", "updated_parsed"):
        val = getattr(entry, attr, None)
        if val:
            try:
                return datetime.fromtimestamp(calendar.timegm(val), tz=timezone.utc)
            except Exception:
                pass
    raw = getattr(entry, "published", None) or getattr(entry, "updated", None)
    if raw:
        try:
            parsed = parsedate_to_datetime(raw)
            if parsed.tzinfo is None:
                return parsed.replace(tzinfo=timezone.utc)
            return parsed.astimezone(timezone.utc)
        except Exception:
            pass
    return None


def parse_articles(content: bytes, feed_url: str, source_name: str, index) -> list[dict]:
    check_document(content)
    feed = feedparser.parse(content)
    domains = publisher_domains(feed_url)
    articles = []
    for entry in feed.entries:
        raw_link = getattr(entry, "link", "") or ""
        title = plain_text(getattr(entry, "title", "") or "", 500)
        summary = plain_text(getattr(entry, "summary", "") or getattr(entry, "description", "") or "", 2000)
        if not title:
            continue
        link = safe_link(raw_link, domains)
        # Articles without an acceptable link are kept under a stable identifier that is not a URL.
        key = link or "urn:lookout:article:" + hashlib.sha256(f"{feed_url}\n{raw_link or title}".encode()).hexdigest()
        text = f"{title} {summary}"
        articles.append(dict(title=title, url=key, source_name=source_name, published_at=_parse_date(entry),
                             summary=summary or None, extracted_cves=_extract_cves(text),
                             extracted_actors=sorted({a.name for a in find_actors(text, index)}),
                             extracted_malware=[], tags=["rss"]))
    return articles


async def run_rss_ingest(url: str, source_name: str) -> dict:
    logger.info("Starting RSS ingest from %s", url)
    async with fetch_client(timeout=30) as client:
        resp = await fetch(client, url, headers={"User-Agent": "Lookout-ThreatIntel/1.0"}, expect="xml")

    async with AsyncSessionLocal() as db:
        index = name_index((await db.scalars(select(Actor))).all(),
                           [name for name in (await db.scalars(select(Malware.name))).all() if name])
        articles = parse_articles(resp.content, url, source_name, index)
        for article in articles:
            stmt = insert(NewsArticle).values(**article)
            await db.execute(stmt.on_conflict_do_update(index_elements=["url"], set_={
                name: stmt.excluded[name] for name in ("title", "summary", "extracted_cves", "extracted_actors")}))
        await db.commit()

    logger.info("RSS ingest from %s complete: %d articles upserted", source_name, len(articles))
    return {"source": source_name, "upserted": len(articles)}
