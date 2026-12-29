"""Ingests threat indicators from AlienVault OTX (requires API key).

First run fetches all pages. Subsequent runs pass modified_since=<last_ingested_at>
so only new/updated pulses are fetched, keeping incremental runs to 1-2 pages.
"""
import logging
from datetime import datetime, timezone
from urllib.parse import urlparse

import httpx

from app.services.ingest.fetch import fetch, fetch_client
from app.services.lifecycle import parse_timestamp, store_indicators

from app.db.session import AsyncSessionLocal
from app.services.ioc_types import normalize_ioc_type

logger = logging.getLogger(__name__)

_API_PATH = "/api/v1/pulses/subscribed"
_PAGE_SIZE = 100

_TYPE_MAP = {
    "IPv4": "ip",
    "IPv6": "ip",
    "domain": "domain",
    "hostname": "domain",
    "URL": "url",
    "FileHash-MD5": "hash-md5",
    "FileHash-SHA256": "hash-sha256",
    "FileHash-SHA1": "hash-sha1",
}


# Only pulses whose author allows community-wide sharing.
_SHAREABLE_TLP = {"white", "clear", "green"}


def shareable(pulse: dict) -> bool:
    tlp = str(pulse.get("TLP") or pulse.get("tlp") or "").strip().lower().removeprefix("tlp:")
    return tlp in _SHAREABLE_TLP


def _names(values) -> list[str]:
    """OTX lists hold either strings or objects with a display_name."""
    names = []
    for value in values or []:
        name = value.get("display_name") or value.get("name") if isinstance(value, dict) else value
        if isinstance(name, str) and name.strip():
            names.append(name.strip())
    return names


def _pulse_rows(pulse: dict, now: datetime) -> list[dict]:
    pulse_date = parse_timestamp(pulse.get("modified")) or parse_timestamp(pulse.get("created"))
    context = dict(
        families=_names(pulse.get("malware_families")),
        actors=_names([pulse.get("adversary")]),
        campaigns=[],
    )
    rows = []
    for indicator in pulse.get("indicators", []):
        ioc_type = _TYPE_MAP.get(indicator.get("type", ""))
        value = (indicator.get("indicator") or "").strip()
        if not ioc_type or not value:
            continue
        # Editing a pulse does not re-observe its older indicators.
        seen = parse_timestamp(indicator.get("created")) or pulse_date or now
        rows.append(dict(type=normalize_ioc_type(ioc_type), value=value, source="alienvault_otx",
                         first_seen=seen, last_seen=seen, tags=(pulse.get("tags") or [])[:10], **context))
    return rows


def _first_page_url(url: str, since: datetime | None) -> str:
    parsed = urlparse(url)
    base = f"https://{parsed.netloc}{_API_PATH}"
    params = f"limit={_PAGE_SIZE}"
    if since:
        # OTX accepts ISO 8601 UTC without timezone suffix
        params += f"&modified_since={since.strftime('%Y-%m-%dT%H:%M:%S')}"
    return f"{base}?{params}"


async def run_alienvault_ingest(url: str, token: str | None = None, since: datetime | None = None) -> dict:
    if not token:
        raise ValueError("AlienVault OTX requires an API key — add it in the feed settings")

    headers = {"X-OTX-API-KEY": token}
    now = datetime.now(timezone.utc)
    upserted = 0
    page = 1
    next_url: str | None = _first_page_url(url, since)

    if since:
        logger.info("AlienVault OTX: incremental fetch (modified since %s)", since.isoformat())
    else:
        logger.info("AlienVault OTX: full fetch (no prior ingestion timestamp)")

    rows = []
    skipped = 0
    async with fetch_client(timeout=60) as client:
        while next_url:
            if httpx.URL(next_url).copy_with(query=None) != httpx.URL("https://otx.alienvault.com" + _API_PATH):
                raise ValueError("Unexpected OTX endpoint")
            logger.info("AlienVault OTX: fetching page %d", page)
            data = (await fetch(client, next_url, headers=headers, attempts=3, expect="json")).json()
            next_url = data.get("next")
            for pulse in data.get("results") or []:
                if not shareable(pulse):
                    skipped += 1
                    continue
                rows.extend(_pulse_rows(pulse, now))
            page += 1

    # Stored once, after every page has arrived, so a failure part-way writes nothing.
    async with AsyncSessionLocal() as db:
        for offset in range(0, len(rows), 500):
            upserted += await store_indicators(db, rows[offset:offset + 500])
        await db.commit()

    if skipped:
        logger.info("AlienVault OTX: skipped %d pulses not marked TLP:CLEAR, WHITE or GREEN", skipped)
    logger.info("AlienVault OTX ingest complete: %d pages, %d IOCs upserted", page - 1, upserted)
    return {"upserted": upserted}
