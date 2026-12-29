"""Ingests IOC URLs from Abuse.ch URLhaus CSV feed."""
import csv
import io
import logging
from datetime import datetime, timezone

from app.services.ingest.fetch import fetch, fetch_client
from app.services.lifecycle import parse_timestamp, store_indicators

from app.db.session import AsyncSessionLocal

logger = logging.getLogger(__name__)


async def run_urlhaus_csv_ingest(url: str) -> dict:
    logger.info("Starting URLhaus CSV ingest from %s", url)
    async with fetch_client(timeout=30) as client:
        resp = await fetch(client, url, headers={"User-Agent": "Lookout-ThreatIntel/1.0"})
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
            _, dateadded, ioc_url, url_status, last_online, _, tags_raw, _, _ = row[:9]
            ioc_url = ioc_url.strip()
            if not ioc_url:
                continue

            online = url_status.strip() == "online"
            first_seen = parse_timestamp(dateadded)
            last_seen = parse_timestamp(last_online) or (now if online else first_seen)

            confidence = 80 if online else 60
            tags = [t.strip() for t in tags_raw.split(",") if t.strip()]

            batch.append(dict(
                type="url",
                value=ioc_url,
                source="urlhaus",
                confidence=confidence,
                first_seen=first_seen,
                last_seen=last_seen,
                tags=tags,
            ))
            if len(batch) >= 500:
                await store_indicators(db, batch)
                batch.clear()
            upserted += 1

        await store_indicators(db, batch)
        await db.commit()

    logger.info("URLhaus CSV ingest complete: %d IOCs upserted", upserted)
    return {"upserted": upserted}
