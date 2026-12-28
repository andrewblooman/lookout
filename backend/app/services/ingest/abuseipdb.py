"""Import a bounded sample of high-confidence IP reports from AbuseIPDB."""
from datetime import datetime
from ipaddress import ip_address

import httpx
from app.services.lifecycle import store_indicators

from app.db.session import AsyncSessionLocal

URL = "https://api.abuseipdb.com/api/v2/blacklist"


async def run_abuseipdb_ingest(url: str, token: str | None = None) -> dict:
    if url != URL or not token:
        raise ValueError(f"AbuseIPDB requires an API key and the URL {URL}")
    async with httpx.AsyncClient(timeout=30) as client:
        response = await client.get(
            URL, headers={"Key": token, "Accept": "application/json"},
            params={"limit": 500, "confidenceMinimum": 90},
        )
        response.raise_for_status()
        reports = response.json()["data"]

    rows = {}
    for report in reports:
        address = ip_address(report["ipAddress"])
        score = int(report["abuseConfidenceScore"])
        if not address.is_global or not 90 <= score <= 100:
            continue
        rows[address] = dict(
            type="ip", value=str(address), source="AbuseIPDB", confidence=score,
            last_seen=datetime.fromisoformat(report["lastReportedAt"]),
        )
    if not rows:
        return {"upserted": 0}
    async with AsyncSessionLocal() as db:
        count = await store_indicators(db, list(rows.values()))
        await db.commit()
        return {"upserted": count}
