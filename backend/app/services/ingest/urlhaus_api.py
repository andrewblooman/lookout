"""Authenticated abuse.ch feeds. Only retrieve indicator metadata."""
from app.services.ingest.fetch import fetch, fetch_client
from app.services.lifecycle import parse_timestamp, store_indicators

from app.db.session import AsyncSessionLocal
from app.services.indicators.context import families_from_tags

PAYLOADS = "https://urlhaus-api.abuse.ch/v1/payloads/recent/"
URLS = "https://urlhaus-api.abuse.ch/v1/urls/recent/"
THREATFOX = "https://threatfox-api.abuse.ch/api/v1/"
TYPES = {"domain": "domain", "url": "url", "ip:port": "ip:port",
         "sha256_hash": "hash-sha256", "md5_hash": "hash-md5", "sha1_hash": "hash-sha1"}


async def _store(source, indicators):
    values = []
    for kind, value, score, first, last, tags, context in indicators:
        if not kind or not value:
            continue
        values.append(dict(type=kind, value=value, source=source, confidence=score,
                           first_seen=parse_timestamp(first), last_seen=parse_timestamp(last),
                           tags=list(dict.fromkeys(t for t in tags if t)), **context))
    count = 0
    async with AsyncSessionLocal() as db:
        for offset in range(0, len(values), 500):
            count += await store_indicators(db, values[offset:offset + 500])
        await db.commit()
    return {"upserted": count}


async def run_urlhaus_api_ingest(url: str, token: str | None = None) -> dict:
    if url not in (URLS, PAYLOADS) or not token:
        raise ValueError("URLhaus requires an official recent URLs or payloads endpoint and Auth-Key")
    async with fetch_client(timeout=30) as client:
        data = (await fetch(client, url, headers={"Auth-Key": token}, expect="json")).json()
    if url == URLS:
        return await _store("urlhaus_urls", (
            ("url", item["url"], None, item["date_added"], None,
             [item.get("url_status"), *(item.get("tags") or [])],
             dict(threat_type=item.get("threat"), families=families_from_tags(item.get("tags"))))
            for item in data["urls"]
        ))
    return await _store("urlhaus_api", (
        (TYPES[key], item.get(key), None, item["firstseen"], None,
         [item.get("file_type"), item.get("signature")],
         dict(threat_type="payload", families=[item.get("signature")]))
        for item in data["payloads"] for key in ("sha256_hash", "md5_hash")
    ))


async def run_threatfox_ingest(url: str, token: str | None = None) -> dict:
    if url != THREATFOX or not token:
        raise ValueError(f"ThreatFox requires {THREATFOX} and an Auth-Key")
    async with fetch_client(timeout=30) as client:
        data = (await fetch(client, url, method="POST", headers={"Auth-Key": token},
                            # Overlap daily polls so scheduling jitter leaves no gap.
                            json={"query": "get_iocs", "days": 2}, expect="json")).json()
    if data.get("query_status") == "no_result":
        return {"upserted": 0}
    if data.get("query_status") != "ok":
        raise ValueError("ThreatFox query failed")
    return await _store("threatfox", (
        (TYPES.get(item["ioc_type"]), item["ioc"], item.get("confidence_level"),
         item["first_seen"], item.get("last_seen"), item.get("tags") or [],
         dict(threat_type=item.get("threat_type"),
              families=[item.get("malware_printable")] if item.get("malware_printable") not in (None, "Unknown malware") else []))
        for item in data["data"]
    ))
