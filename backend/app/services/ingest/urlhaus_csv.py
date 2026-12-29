"""Ingests IOC URLs from the abuse.ch URLhaus recent export.

Since 21 October 2026 abuse.ch serves exports only with an Auth-Key in the URL path.
The feed row holds the key-free EXPORT address; the key is added at fetch time.
"""
import csv
import io
import logging
from datetime import datetime, timezone
from urllib.parse import quote

from app.services.ingest.fetch import fetch, fetch_client
from app.services.lifecycle import parse_timestamp, store_indicators

from app.db.session import AsyncSessionLocal
from app.services.indicators.context import families_from_tags

logger = logging.getLogger(__name__)


EXPORT = "https://urlhaus-api.abuse.ch/v2/files/exports/recent.csv"


def export_url(token: str) -> str:
    return f"https://urlhaus-api.abuse.ch/v2/files/exports/{quote(token, safe='')}/recent.csv"


async def run_urlhaus_csv_ingest(url: str, token: str | None = None) -> dict:
    if url != EXPORT or not token:
        raise ValueError(f"URLhaus exports need an abuse.ch Auth-Key and the URL {EXPORT}")
    logger.info("Starting URLhaus CSV ingest")
    async with fetch_client(timeout=30) as client:
        resp = await fetch(client, export_url(token), headers={"User-Agent": "Lookout-ThreatIntel/1.0"}, expect="csv")
        text = resp.text

    upserted = 0
    now = datetime.now(timezone.utc)

    async with AsyncSessionLocal() as db:
        batch = []
        reader = csv.reader(
            line for line in io.StringIO(text) if not line.startswith("#")
        )
        for row in reader:
            if len(row) < 9:
                continue
            _, dateadded, ioc_url, url_status, last_online, threat, tags_raw, _, _ = row[:9]
            ioc_url = ioc_url.strip()
            if not ioc_url:
                continue

            online = url_status.strip() == "online"
            first_seen = parse_timestamp(dateadded)
            last_seen = parse_timestamp(last_online) or (now if online else first_seen)

            tags = [t.strip() for t in tags_raw.split(",") if t.strip()]

            batch.append(dict(
                type="url",
                value=ioc_url,
                source="urlhaus",
                first_seen=first_seen,
                last_seen=last_seen,
                tags=tags,
                threat_type=threat.strip() or None,
                families=families_from_tags(tags),
            ))
            if len(batch) >= 500:
                await store_indicators(db, batch)
                batch.clear()
            upserted += 1

        await store_indicators(db, batch)
        await db.commit()

    logger.info("URLhaus CSV ingest complete: %d IOCs upserted", upserted)
    return {"upserted": upserted}
