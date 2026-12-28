"""Imports actors and their attributed malware families from Malpedia's public API."""
import asyncio
import logging
import uuid
from collections import defaultdict
from urllib.parse import quote, urlparse, urlunparse

import httpx
import pycountry
from sqlalchemy import select

from app.db.session import AsyncSessionLocal
from app.models import Actor, EntityEvidence, Malware
from app.services.ingest.attack_evidence import category
from app.services.ingest.campaign_store import EntityIndex, merge_rows
from app.services.lifecycle import parse_timestamp

logger = logging.getLogger(__name__)

SOURCE = "malpedia"
_BASE = "https://malpedia.caad.fkie.fraunhofer.de"

# Names used by the other feeds where they differ from ISO 3166.
_ISO_COUNTRY = {
    "RU": "Russia", "IR": "Iran", "KP": "North Korea", "KR": "South Korea",
    "VN": "Vietnam", "TR": "Turkey", "SY": "Syria", "TW": "Taiwan",
}

_MOTIVATION_MAP = {
    "espionage": "espionage",
    "information theft": "espionage",
    "cybercrime": "financial",
    "financial crime": "financial",
    "financial gain": "financial",
    "financial theft": "financial",
    "extortion": "financial",
    "business email compromise": "financial",
    "sabotage": "sabotage",
    "destruction": "sabotage",
    "data destruction": "sabotage",
    "hacktivism": "hacktivist",
    "information operations": "hacktivist",
    "influence operations": "hacktivist",
}


def _derive_base_url(url: str) -> str:
    parsed = urlparse(url)
    if not parsed.scheme or not parsed.netloc:
        return _BASE

    path = parsed.path.rstrip("/")
    if path.endswith("/api"):
        path = path[:-4]
    if "/api/" in path:
        path = path.split("/api/")[0]

    return urlunparse(parsed._replace(path=path, params="", query="", fragment="")).rstrip("/") or _BASE


def _normalize_motivation(raw: str | list[str] | None) -> str | None:
    if isinstance(raw, list):
        raw = raw[0] if raw else None
    return _MOTIVATION_MAP.get(str(raw).lower().strip()) if raw else None


def _country(code: str | None) -> str | None:
    code = (code or "").strip().upper()
    if not code:
        return None
    match = pycountry.countries.get(alpha_2=code)
    return _ISO_COUNTRY.get(code) or (match.name if match else None)


def _references(urls):
    """Malpedia publishes bare links, so label each with its address."""
    return [
        {"title": url.split("://", 1)[1].rstrip("/"), "url": url, "source": SOURCE}
        for url in dict.fromkeys(urls or [])
        if url.startswith(("https://", "http://"))
    ]


async def _get(client, url, attempts=4):
    """Fetch JSON, waiting and retrying when Malpedia is rate limiting or unavailable."""
    for attempt in range(1, attempts + 1):
        resp = await client.get(url)
        if attempt == attempts or (resp.status_code != 429 and resp.status_code < 500):
            break
        after = resp.headers.get("Retry-After", "")
        delay = min(int(after) if after.isdigit() else 10 * 2 ** (attempt - 1), 120)
        logger.warning("Malpedia returned %d, retrying in %ds (attempt %d/%d)",
                       resp.status_code, delay, attempt, attempts)
        await asyncio.sleep(delay)
    resp.raise_for_status()
    data = resp.json()
    if not isinstance(data, dict) or not data:
        raise ValueError(f"Malpedia returned no records from {url}")
    return data


def _match_actors(published, index, previous):
    """Pair Malpedia actors with local ones. Each local record is used at most once."""
    matched, pending = {}, []
    # Repeat earlier matches first: imported aliases can make a name ambiguous.
    for name, data in published.items():
        if data["uuid"] in previous:
            matched[name] = previous[data["uuid"]]
    claimed = {record.id for record in matched.values()}
    for name in published:
        if name in matched:
            continue
        record = index.names.get(index.key(name))
        if record and record.id not in claimed:
            matched[name] = record
            claimed.add(record.id)
        else:
            pending.append(name)
    for name in pending:
        candidates = index.aliases.get(index.key(name), set())
        if len(candidates) != 1:
            candidates = set()
            for synonym in published[name]["synonyms"]:
                key = index.key(synonym)
                candidates |= index.aliases.get(key, set())
                if key in index.names:
                    candidates.add(index.names[key])
        # Shared or already used names are not enough to merge two actors.
        if len(candidates) == 1 and not {r.id for r in candidates} & claimed:
            matched[name] = candidates.pop()
            claimed.add(matched[name].id)
    return matched


async def import_malpedia(db, actors, families, base_url=_BASE):
    published, skipped = {}, 0
    for data in actors.values():
        name = (data.get("value") or "").strip()
        if not name:
            skipped += 1
            continue
        meta = data.get("meta") or {}
        published[name] = dict(
            uuid=data.get("uuid"),
            synonyms=[s for s in dict.fromkeys(meta.get("synonyms") or []) if s and s != name],
            country=_country(meta.get("country")),
            motivation=_normalize_motivation(meta.get("cfr-type-of-incident")),
            description=(data.get("description") or "").strip() or None,
            references=_references(meta.get("refs")),
        )

    index = EntityIndex(db, Actor, (await db.scalars(select(Actor))).all())
    evidence = {e.entity_id: e for e in await db.scalars(
        select(EntityEvidence).where(EntityEvidence.kind.in_(["actor", "malware"])))}
    previous = {evidence[a.id].details.get("malpedia_id"): a for a in index.names.values() if a.id in evidence}
    previous.pop(None, None)
    records = _match_actors(published, index, previous)
    enriched = len(records)
    refs, links, terms = defaultdict(list), defaultdict(dict), {}
    owners = defaultdict(set)
    for name, data in published.items():
        actor = records.get(name)
        if actor is None:
            actor = records[name] = Actor(id=uuid.uuid4(), name=name, aliases=[], source=SOURCE)
            db.add(actor)
        own = actor.source == SOURCE
        for field, value in (("origin_country", data["country"]), ("motivation", data["motivation"]),
                             ("description", data["description"])):
            # Fill gaps in other providers' records without replacing their text.
            if value and (own or not getattr(actor, field)):
                setattr(actor, field, value)
        terms[actor.id] = [t for t in [name, *data["synonyms"]] if t.casefold() != actor.name.casefold()]
        known = {a.casefold() for a in actor.aliases or []}
        actor.aliases = [*(actor.aliases or []), *(t for t in terms[actor.id] if t.casefold() not in known)]
        refs[actor.id] = data["references"]
        for synonym in data["synonyms"]:
            owners[index.key(synonym)].add(name)
    for name in published:
        owners[index.key(name)] = {name}

    malware = EntityIndex(db, Malware, (await db.scalars(select(Malware))).all())
    unattributed, linked = 0, set()
    for code, family in families.items():
        attribution = family.get("attribution") or []
        if not attribution:
            continue
        found = {next(iter(owners[key])) for key in map(index.key, attribution) if len(owners.get(key, ())) == 1}
        record = malware.resolve((family.get("common_name") or "").strip(), SOURCE) if found else None
        if record is None:
            unattributed += 1
            continue
        linked.add(record.id)
        description = (family.get("description") or "").strip()
        if description and not record.description:
            record.description = description
            record.category = record.category or category(description)
        if record.source == SOURCE:
            record.aliases = list(dict.fromkeys([*(record.aliases or []), *(family.get("alt_names") or [])]))
        refs[record.id] = merge_rows(refs[record.id], _references(family.get("urls")), "url")
        stamp = parse_timestamp(family.get("updated"))
        for actor in (records[name] for name in found):
            for entity, other, kind in ((actor, record, "malware"), (record, actor, "actor")):
                links[entity.id].setdefault(other.id, dict(
                    id=str(other.id), name=other.name, kind=kind, source=SOURCE,
                    date=stamp.isoformat() if stamp else None,
                    url=f"{base_url}/details/{quote(code)}",
                ))
    await db.flush()

    actor_ids = {a.id: published[name]["uuid"] for name, a in records.items()}
    for uid in refs.keys() | links.keys() | evidence.keys():
        row = evidence.get(uid)
        if row is None:
            row = EntityEvidence(entity_id=uid, kind="actor" if uid in actor_ids else "malware", details={})
            db.add(row)
        details = dict(row.details)
        for field, new, key in (("references", refs.get(uid, []), "url"),
                                ("links", sorted(links.get(uid, {}).values(), key=lambda r: r["name"]), "id")):
            others = [r for r in details.get(field, []) if r.get("source") != SOURCE]
            details[field] = merge_rows(others, new, key)
        details["terms"] = terms.get(uid, [])
        if uid in actor_ids:
            details["malpedia_id"] = actor_ids[uid]
        row.details = details
    await db.flush()
    return dict(enriched=enriched, inserted=len(published) - enriched, families=len(linked),
                skipped=skipped, unattributed=unattributed)


async def run_malpedia_ingest(url: str, token: str | None = None) -> dict:
    logger.info("Starting Malpedia ingest")
    base_url = _derive_base_url(url)
    headers = {"Authorization": f"Bearer {token}"} if token else {}

    async with httpx.AsyncClient(timeout=90, headers=headers) as client:
        actors = await _get(client, f"{base_url}/api/get/actors")
        families = await _get(client, f"{base_url}/api/get/families")

    async with AsyncSessionLocal() as db:
        result = await import_malpedia(db, actors, families, base_url)
        await db.commit()

    logger.info(
        "Malpedia ingest complete: %(enriched)d actors enriched, %(inserted)d inserted, %(skipped)d skipped; "
        "%(families)d malware families linked, %(unattributed)d with an unrecognised actor or name", result)
    return result
