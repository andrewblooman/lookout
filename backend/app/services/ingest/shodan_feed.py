"""Ingests host intelligence from Shodan (requires API key)."""
import logging
from datetime import datetime, timezone

from app.services.ingest.fetch import check_body, fetch, fetch_client
from app.services.lifecycle import store_indicators

from app.db.session import AsyncSessionLocal

logger = logging.getLogger(__name__)

API_URL = "https://api.shodan.io/shodan/host/search"

# Only queries that find attacker infrastructure. Vulnerable hosts are potential victims,
# not indicators, so queries such as has_vuln are never used here.
_DEFAULT_QUERIES = {
    "tag:c2": "c2",
    "tag:malware": "malware",
}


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
            for query, threat_type in _DEFAULT_QUERIES.items():
                params = {"key": token, "query": query, "minify": "true"}
                # A failed query fails the run, so a partial result never refreshes some entries but not others.
                resp = await fetch(client, API_URL, params=params, raise_for_status=False)
                if resp.status_code == 403:
                    body = resp.json() if resp.headers.get("content-type", "").startswith("application/json") else {}
                    msg = body.get("error", "403 Forbidden")
                    raise ValueError(
                        f"Shodan search API access denied ({msg}). "
                        "The /shodan/host/search endpoint requires a paid Shodan membership."
                    )
                resp.raise_for_status()
                check_body(resp, "json")
                data = resp.json()

                for match in data.get("matches", []):
                    ip = match.get("ip_str", "").strip()
                    if not ip:
                        continue
                    tags = match.get("tags") or []
                    batch.append(dict(
                        type="ip",
                        value=ip,
                        source="shodan",
                        last_seen=now,
                        tags=tags,
                        threat_type=threat_type,
                    ))
                    if len(batch) >= 500:
                        await store_indicators(db, batch)
                        batch.clear()
                    upserted += 1

            await store_indicators(db, batch)
            await db.commit()

    logger.info("Shodan ingest complete: %d IPs upserted", upserted)
    return {"upserted": upserted}
