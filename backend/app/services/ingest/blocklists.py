"""Connectors for freely published indicator lists.

Each parser turns one provider document into indicator rows. ``run_list`` fetches,
parses and stores a whole list in one transaction, so a failure part-way stores nothing,
and every indicator still listed has its listing time refreshed.
"""
import csv
import io
import json
import logging
from datetime import datetime, timedelta, timezone

from app.db.session import AsyncSessionLocal
from app.services.ingest.fetch import Truncated, fetch, fetch_client
from app.services.lifecycle import parse_timestamp, store_indicators

logger = logging.getLogger(__name__)

SPAMHAUS_DROP = ("https://www.spamhaus.org/drop/drop_v4.json", "https://www.spamhaus.org/drop/drop_v6.json")
FEODO = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"
SSLBL = "https://sslbl.abuse.ch/blacklist/sslblacklist.csv"
BOTVRIJ = "https://www.botvrij.eu/data/"
BOTVRIJ_LISTS = {"ioclist.ip-dst": "ip", "ioclist.domain": "domain", "ioclist.url": "url",
                 "ioclist.md5": "hash-md5", "ioclist.sha1": "hash-sha1", "ioclist.sha256": "hash-sha256"}
ET_COMPROMISED = "https://rules.emergingthreats.net/blockrules/compromised-ips.txt"
DSHIELD = "https://feeds.dshield.org/block.txt"
CINS = "https://cinsscore.com/list/ci-badguys.txt"
BLOCKLIST_DE = "https://lists.blocklist.de/lists/all.txt"
PHISHING_DATABASE = "https://phish.co.za/latest/phishing-domains-ACTIVE.txt"
CIRCL_OSINT = "https://www.circl.lu/doc/misp/feed-osint/"
# CIRCL publishes thousands of events. Each run reads those changed recently, newest first.
CIRCL_DAYS = 30
CIRCL_MAX_EVENTS = 300


def _lines(text: str):
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            yield line


def parse_spamhaus_drop(text: str) -> list[dict]:
    rows, metadata = [], None
    for line in text.splitlines():
        if not line.strip():
            continue
        record = json.loads(line)
        if record.get("type") == "metadata":
            metadata = record
        elif record.get("cidr"):
            rows.append(dict(type="cidr", value=record["cidr"], threat_type="hijacked_or_criminal_netblock",
                             tags=[record["sblid"]] if record.get("sblid") else []))
    # The file ends with a metadata record that counts the entries. Without it, the file is cut short.
    if metadata is None or int(metadata.get("records", -1)) != len(rows):
        raise Truncated("Spamhaus DROP file is incomplete (metadata record missing or count differs)")
    return rows


def parse_feodo(text: str) -> list[dict]:
    rows = []
    for entry in json.loads(text):
        if not entry.get("ip_address") or not entry.get("port"):
            continue
        rows.append(dict(type="ip:port", value=f"{entry['ip_address']}:{entry['port']}", threat_type="botnet_cc",
                         families=[entry["malware"]] if entry.get("malware") else [],
                         first_seen=parse_timestamp(entry.get("first_seen")),
                         last_seen=parse_timestamp(entry.get("last_online")),
                         tags=[entry["status"]] if entry.get("status") else []))
    return rows


def parse_sslbl(text: str) -> list[dict]:
    rows = []
    for record in csv.reader(line for line in io.StringIO(text) if not line.startswith("#")):
        if len(record) < 3:
            continue
        listed, sha1, reason = record[0], record[1], record[2].strip()
        # Reasons read "<family> C&C" for botnet controllers.
        family = reason[:-4].strip() if reason.endswith(" C&C") else ""
        rows.append(dict(type="cert-sha1", value=sha1, threat_type="botnet_cc" if family else None,
                         families=[family] if family else [], first_seen=parse_timestamp(listed), tags=[reason]))
    return rows


def parse_botvrij(text: str, kind: str) -> list[dict]:
    rows = []
    for line in text.splitlines():
        value, _, comment = line.partition("#")
        value = value.strip()
        if not value:
            continue
        # "<value> # <type> - <report title> (<event id>)"
        report = comment.split(" - ", 1)[1].strip() if " - " in comment else ""
        rows.append(dict(type=kind, value=value, tags=[report[:120]] if report else []))
    return rows


def parse_plain(kind: str, threat_type: str):
    def parse(text: str) -> list[dict]:
        return [dict(type=kind, value=line.split()[0], threat_type=threat_type) for line in _lines(text)]
    return parse


def parse_dshield(text: str) -> list[dict]:
    rows = []
    for line in text.splitlines():
        if line.startswith("#") or not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) < 3 or parts[0] == "Start":
            continue
        rows.append(dict(type="cidr", value=f"{parts[0].strip()}/{parts[2].strip()}", threat_type="scanning",
                         tags=[p.strip()[:80] for p in parts[4:6] if p.strip()]))
    return rows


_MISP_TYPES = {
    "ip-dst": "ip", "ip-src": "ip", "domain": "domain", "hostname": "domain", "url": "url", "link": None,
    "md5": "hash-md5", "sha1": "hash-sha1", "sha256": "hash-sha256", "x509-fingerprint-sha1": "cert-sha1",
}


def parse_misp_event(event: dict) -> list[dict]:
    """Attributes flagged to_ids from one MISP event (including its objects)."""
    event = event.get("Event", event)
    tags = [t["name"] for t in event.get("Tag", []) if isinstance(t, dict) and t.get("name")]
    families = [t.split("=", 1)[1].strip('"') for t in tags if t.startswith("misp-galaxy:malpedia=")]
    actors = [t.split("=", 1)[1].strip('"') for t in tags if t.startswith("misp-galaxy:threat-actor=")]
    title = (event.get("info") or "").strip()[:200]
    attributes = list(event.get("Attribute", []))
    for obj in event.get("Object", []):
        attributes += obj.get("Attribute", [])
    rows = []
    for attribute in attributes:
        if not attribute.get("to_ids"):
            continue
        kind, value = attribute.get("type", ""), attribute.get("value", "")
        if kind in ("ip-dst|port", "ip-src|port"):
            host, _, port = value.partition("|")
            kind, value = "ip:port", f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        elif kind in ("domain|ip",):
            kind, value = "domain", value.split("|", 1)[0]
        elif kind.startswith("filename|"):
            kind, value = kind.split("|", 1)[1], value.split("|", 1)[-1]
            kind = _MISP_TYPES.get(kind)
        else:
            kind = _MISP_TYPES.get(kind)
        if not kind:
            continue
        rows.append(dict(type=kind, value=value, families=families, actors=actors,
                         campaigns=[title] if title else [],
                         last_seen=_epoch(attribute.get("timestamp")) or _epoch(event.get("timestamp"))))
    return rows


def _epoch(value) -> datetime | None:
    try:
        return datetime.fromtimestamp(int(value), tz=timezone.utc)
    except (TypeError, ValueError, OverflowError):
        return None


async def _store(source: str, rows: list[dict]) -> dict:
    for row in rows:
        row["source"] = source
    count = 0
    async with AsyncSessionLocal() as db:
        for offset in range(0, len(rows), 500):
            count += await store_indicators(db, rows[offset:offset + 500])
        await db.commit()
    return {"listed": len(rows), "stored": count}


async def run_list(url: str, source: str, parse, expect: str, allowed: tuple[str, ...]) -> dict:
    if url not in allowed:
        raise ValueError(f"{source} feeds must use {' or '.join(allowed)}")
    async with fetch_client(timeout=60) as client:
        rows = parse((await fetch(client, url, expect=expect)).text)
    if not rows:
        raise ValueError(f"{source} returned an empty list")
    return await _store(source, rows)


async def run_spamhaus_drop(url: str) -> dict:
    return await run_list(url, "spamhaus_drop", parse_spamhaus_drop, "text", SPAMHAUS_DROP)


async def run_botvrij(url: str) -> dict:
    if url != BOTVRIJ:
        raise ValueError(f"botvrij.eu feeds must use {BOTVRIJ}")
    rows = []
    async with fetch_client(timeout=60) as client:
        for name, kind in BOTVRIJ_LISTS.items():
            rows += parse_botvrij((await fetch(client, BOTVRIJ + name, expect="text")).text, kind)
    return await _store("botvrij", rows)


async def run_circl_osint(url: str) -> dict:
    if url != CIRCL_OSINT:
        raise ValueError(f"CIRCL OSINT feeds must use {CIRCL_OSINT}")
    since = datetime.now(timezone.utc) - timedelta(days=CIRCL_DAYS)
    rows = []
    async with fetch_client(timeout=60) as client:
        manifest = (await fetch(client, CIRCL_OSINT + "manifest.json", expect="json")).json()
        recent = sorted(((uid, _epoch(meta.get("timestamp"))) for uid, meta in manifest.items()
                         if isinstance(meta, dict) and (_epoch(meta.get("timestamp")) or since) > since),
                        key=lambda item: item[1], reverse=True)[:CIRCL_MAX_EVENTS]
        for uid, _ in recent:
            if not all(c in "0123456789abcdef-" for c in uid.lower()):
                continue
            event = (await fetch(client, f"{CIRCL_OSINT}{uid}.json", expect="json")).json()
            rows += parse_misp_event(event)
    logger.info("CIRCL OSINT: %d recent events, %d to_ids attributes", len(recent), len(rows))
    return await _store("circl_osint", rows)
