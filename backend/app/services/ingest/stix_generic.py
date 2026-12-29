"""Ingests a generic STIX 2.x bundle — maps intrusion-sets to actors, indicators to IOCs."""
import logging
import re
from collections import defaultdict
from datetime import datetime, timezone

from sqlalchemy import select
from app.services.lifecycle import parse_timestamp, store_indicators

from app.db.session import AsyncSessionLocal
from app.models import Actor, Malware
from app.services.ingest.fetch import fetch, fetch_client
from app.services.ingest.campaign_store import EntityIndex, entity_link, store_campaigns
from app.services.ioc_types import normalize_ioc_type

logger = logging.getLogger(__name__)

_PATTERN_RULES = [
    (re.compile(r"ipv4-addr:value\s*=\s*'([^']+)'", re.I), "ip"),
    (re.compile(r"ipv6-addr:value\s*=\s*'([^']+)'", re.I), "ip"),
    (re.compile(r"domain-name:value\s*=\s*'([^']+)'", re.I), "domain"),
    (re.compile(r"url:value\s*=\s*'([^']+)'", re.I), "url"),
    (re.compile(r"file:hashes\.SHA-256\s*=\s*'([^']+)'", re.I), "hash-sha256"),
    (re.compile(r"file:hashes\.MD5\s*=\s*'([^']+)'", re.I), "hash-md5"),
    (re.compile(r"file:hashes\.SHA-1\s*=\s*'([^']+)'", re.I), "hash-sha1"),
]


def _parse_stix_pattern(pattern: str) -> list[tuple[str, str]]:
    """Return [(ioc_type, value), ...] from a STIX indicator pattern string."""
    results = []
    for regex, ioc_type in _PATTERN_RULES:
        for match in regex.finditer(pattern):
            results.append((ioc_type, match.group(1).strip()))
    return results


def _sighting_dates(obj, now):
    """Listing a still-valid indicator refreshes it. Past valid_until, keep the provider's dates."""
    first = parse_timestamp(obj.get("valid_from")) or parse_timestamp(obj.get("created"))
    first = min(first, now) if first else None
    until = parse_timestamp(obj.get("valid_until"))
    if until and until <= now:
        return first, min(parse_timestamp(obj.get("modified")) or first or until, until)
    return first, now


def _indicated(objects) -> dict[str, dict[str, list[str]]]:
    """indicator id -> {object type: names} for what each indicator 'indicates'."""
    names = {o["id"]: (o.get("type"), (o.get("name") or "").strip())
             for o in objects if o.get("id") and not o.get("revoked")}
    found: dict[str, dict[str, list[str]]] = defaultdict(lambda: defaultdict(list))
    for rel in objects:
        if rel.get("type") == "relationship" and rel.get("relationship_type") == "indicates":
            kind, name = names.get(rel.get("target_ref"), (None, ""))
            if name:
                found[rel.get("source_ref")][kind].append(name)
    return found


async def import_campaigns(db, objects, source):
    """Import campaigns with their published actors, malware, tools and techniques."""
    by_id = {o["id"]: o for o in objects if o.get("id") and not o.get("revoked")}
    published = [o for o in by_id.values() if o.get("type") == "campaign" and o.get("name")]
    if not published:
        return 0
    related = defaultdict(list)
    for rel in by_id.values():
        if rel.get("type") == "relationship" and rel.get("target_ref") in by_id:
            related[rel.get("source_ref")].append(by_id[rel["target_ref"]])
    actors = EntityIndex(db, Actor, (await db.scalars(select(Actor))).all())
    malware = EntityIndex(db, Malware, (await db.scalars(select(Malware))).all())
    records = []
    for obj in published:
        started = parse_timestamp(obj.get("first_seen")) or parse_timestamp(obj.get("created"))
        links, tools, techniques, actor_ids = {}, set(), set(), []
        for target in related[obj["id"]]:
            kind, name = target["type"], (target.get("name") or "").strip()
            if not name:
                continue
            if kind in ("threat-actor", "intrusion-set"):
                if actor := actors.resolve(name, source):
                    links[actor.id] = entity_link(actor, "actor", started)
                    actor_ids.append(actor.id)
            elif kind == "malware":
                if family := malware.resolve(name, source):
                    links[family.id] = entity_link(family, "malware", started)
            elif kind == "tool":
                tools.add(name)
            elif kind == "attack-pattern":
                techniques.add(name)
        objective = (obj.get("objective") or "").strip()
        records.append((obj["id"], dict(
            name=obj["name"].strip(),
            description=obj.get("description"),
            campaign_type=objective if objective.casefold() not in ("", "none", "unknown") else None,
            start_date=started,
            end_date=parse_timestamp(obj.get("last_seen")),
            # Leave joint attribution to the links instead of picking one actor.
            actor_id=actor_ids[0] if len(set(actor_ids)) == 1 else None,
        ), dict(
            created=obj.get("created"),
            modified=obj.get("modified"),
            references=[{"title": r.get("source_name") or r["url"], "url": r["url"]}
                        for r in obj.get("external_references", []) if r.get("url", "").startswith("https://")],
            techniques=[{"code": None, "name": name} for name in sorted(techniques)],
            tools=sorted(tools),
            links=sorted(links.values(), key=lambda row: (row["kind"], row["name"])),
        )))
    return await store_campaigns(db, source, records)


async def run_stix_generic_ingest(url: str, source_name: str = "stix", token: str | None = None) -> dict:
    logger.info("Starting STIX generic ingest from %s", url)
    headers = {}
    if token:
        headers["Authorization"] = f"Bearer {token}"

    async with fetch_client(timeout=60) as client:
        bundle = (await fetch(client, url, headers=headers, expect="json")).json()

    objects = bundle.get("objects", [])
    indicated = _indicated(objects)
    actors_upserted = 0
    iocs_upserted = 0
    now = datetime.now(timezone.utc)

    async with AsyncSessionLocal() as db:
        batch = []
        for obj in objects:
            obj_type = obj.get("type", "")

            if obj_type == "intrusion-set" and not obj.get("revoked", False):
                name = obj.get("name", "").strip()
                if not name:
                    continue
                mitre_id = None
                for ref in obj.get("external_references", []):
                    if ref.get("source_name") == "mitre-attack":
                        mitre_id = ref.get("external_id")
                        break

                result = await db.execute(
                    select(Actor).where(Actor.mitre_group_id == mitre_id)
                    if mitre_id
                    else select(Actor).where(Actor.name == name)
                )
                existing = result.scalar_one_or_none()
                description = (obj.get("description") or "")[:2000]
                aliases = [a for a in (obj.get("aliases") or []) if a != name]

                if existing:
                    existing.description = description
                    existing.aliases = aliases
                    existing.source = source_name
                else:
                    db.add(Actor(
                        name=name,
                        aliases=aliases,
                        description=description,
                        mitre_group_id=mitre_id,
                        source=source_name,
                    ))
                actors_upserted += 1

            elif obj_type == "indicator" and not obj.get("revoked", False):
                pattern = obj.get("pattern", "")
                if not pattern:
                    continue
                first_seen, last_seen = _sighting_dates(obj, now)
                labels = obj.get("labels") or []
                context = indicated.get(obj.get("id"), {})
                for ioc_type, value in _parse_stix_pattern(pattern):
                    batch.append(dict(
                        type=normalize_ioc_type(ioc_type),
                        value=value,
                        source=source_name,
                        first_seen=first_seen,
                        last_seen=last_seen,
                        tags=labels[:10],
                        threat_type=(obj.get("indicator_types") or [None])[0],
                        families=context.get("malware", []),
                        actors=context.get("intrusion-set", []) + context.get("threat-actor", []),
                        campaigns=context.get("campaign", []),
                    ))
                    if len(batch) >= 500:
                        await store_indicators(db, batch)
                        batch.clear()
                    iocs_upserted += 1

        await store_indicators(db, batch)
        campaigns = await import_campaigns(db, objects, source_name)
        await db.commit()

    logger.info(
        "STIX generic ingest complete (%s): %d actors, %d IOCs, %d campaigns",
        source_name, actors_upserted, iocs_upserted, campaigns,
    )
    return {"actors_upserted": actors_upserted, "iocs_upserted": iocs_upserted, "campaigns_upserted": campaigns}
