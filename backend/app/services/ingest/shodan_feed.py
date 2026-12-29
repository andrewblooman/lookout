"""Ingests host intelligence from Shodan (requires API key)."""
import logging
from datetime import datetime, timezone

from app.services.ingest.fetch import fetch, fetch_client
from app.services.lifecycle import store_indicators

from app.db.session import AsyncSessionLocal

logger = logging.getLogger(__name__)

API_URL = "https://api.shodan.io/shodan/host/search"

_DEFAULT_QUERIES = [
    "tag:c2",
    "tag:malware",
    "has_vuln:true port:445",
]


async def run_shodan_ingest(url: str, token: str | None = None) -> dict:
    if not token:
        raise ValueError("Shodan requires an API key — add it in the feed settings")
    # The key travels as a query parameter, so it only ever goes to Shodan.
    if url != API_URL:
        raise ValueError(f"Shodan feeds must use {API_URL}")
    logger.info("Starting Shodan ingest")
    now = datetime.now(timezone.utc)
    upserted = 0

    async with fetch_client(timeout=30) as client:
        async with AsyncSessionLocal() as db:
            batch = []
            for query in _DEFAULT_QUERIES:
                params = {"key": token, "query": query, "minify": "true"}
                try:
                    resp = await fetch(client, API_URL, params=params, raise_for_status=False)
                    if resp.status_code == 403:
                        body = resp.json() if resp.headers.get("content-type", "").startswith("application/json") else {}
                        msg = body.get("error", "403 Forbidden")
                        raise ValueError(
                            f"Shodan search API access denied ({msg}). "
                            "The /shodan/host/search endpoint requires a paid Shodan membership."
                        )
                    resp.raise_for_status()
                    data = resp.json()
                except ValueError:
                    raise
                except Exception as exc:
                    logger.warning("Shodan query '%s' failed: %s", query, exc)
                    continue

                for match in data.get("matches", []):
                    ip = match.get("ip_str", "").strip()
                    if not ip:
                        continue
                    tags = match.get("tags") or []
                    batch.append(dict(
                        type="ip",
                        value=ip,
                        source="shodan",
                        confidence=70,
                        last_seen=now,
                        tags=tags,
                    ))
                    if len(batch) >= 500:
                        await store_indicators(db, batch)
                        batch.clear()
                    upserted += 1

            await store_indicators(db, batch)
            await db.commit()

    logger.info("Shodan ingest complete: %d IPs upserted", upserted)
    return {"upserted": upserted}
