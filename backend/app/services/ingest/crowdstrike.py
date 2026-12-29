"""Imports the adversaries CrowdStrike publishes, with other vendors' names for them."""
import asyncio
import html
import json
import logging
import re
import uuid
from collections import Counter

from sqlalchemy import delete, select

from app.db.session import AsyncSessionLocal
from app.models import Actor, EntityEvidence
from app.services.geography import country
from app.services.ingest.campaign_store import EntityIndex, merge_rows
from app.services.ingest.fetch import fetch, fetch_client
from app.services.ingest.malpedia import country_name

logger = logging.getLogger(__name__)

SOURCE = "crowdstrike"
_ITEM = re.compile(r'<li class="adversary-item"(.*?)>\s*<button>(.*?)</button>', re.S)
_PANEL = {"description": "actorDescription", "origin": "adversaryOrigin", "aliases": "adversaryIdentifiers",
          "objective": "adversaryObjectives", "motivation": "adversaryMotivations"}


def _text(fragment):
    return " ".join(html.unescape(re.sub(r"<[^>]+>", " ", fragment)).split())


def _codes(attributes, name):
    found = re.search(rf'data-target-{name}="([^"]*)"', attributes)
    return json.loads(html.unescape(found.group(1))) if found else []


def parse_index(page, base_url):
    """Adversaries listed on the page, each with the address of its detail panel."""
    rows = []
    for attributes, label in _ITEM.findall(page):
        panel = re.search(r'data-modal-path="([^"]*)"', attributes)
        panel = html.unescape(panel.group(1)) if panel else ""
        # Only follow panels under the configured page.
        if not panel.startswith(base_url):
            continue
        rows.append(dict(
            name=_text(label), panel=panel, url=base_url + panel[len(base_url):].split("/")[0] + "/",
            countries=sorted({c.name for c in map(country, _codes(attributes, "countries")) if c}),
            # Industry codes carry numeric suffixes, such as media-2.
            sectors=sorted({re.sub(r"-\d+$", "", s).replace("-", " ").capitalize()
                            for s in _codes(attributes, "industries")}),
        ))
    if not rows:
        raise ValueError("CrowdStrike page layout changed: no adversaries found")
    return rows


def parse_panel(page):
    fields = {}
    for field, element in _PANEL.items():
        found = re.search(rf'id="{element}"[^>]*>(.*?)</p>', page, re.S)
        fields[field] = _text(found.group(1)) if found else ""
    if not fields["aliases"] and not fields["description"]:
        raise ValueError("CrowdStrike panel layout changed: no adversary details found")
    fields["aliases"] = [a.strip() for a in fields["aliases"].split(",") if a.strip()]
    return fields


def _origin(text):
    """The country, unless CrowdStrike lists several or only a region."""
    found = [c for c in map(country, text.split(",")) if c]
    return country_name(found[0].alpha_2) if len(found) == 1 else None


def _motivation(motivation, objective):
    if motivation == "Hacktivism":
        return "hacktivist"
    if motivation == "Criminal":
        return "financial"
    if "Intelligence Gathering" in objective:
        return "espionage"
    return "financial" if "Financial Gain" in objective else None


def match_actors(adversaries, index, previous):
    """Pair adversaries with local actors. Each local record is used at most once."""
    matched = {a["url"]: previous[a["url"]] for a in adversaries if a["url"] in previous}
    claimed = {actor.id for actor in matched.values()}

    def by_name(row):
        key = index.key(row["name"])
        aliased = index.aliases.get(key, set())
        attack = [actor for actor in aliased if actor.source == "mitre_attack"]
        for found in (list(aliased), attack):
            if key not in index.names and len(found) == 1:
                return found[0]
        return index.names.get(key)

    def by_identifiers(row):
        # A record's own name counts most, then aliases that few other records share.
        score = Counter()
        for key in {index.key(name) for name in [row["name"], *row["aliases"]]}:
            if key in index.names:
                score[index.names[key]] += 2
            for actor in index.aliases.get(key, ()):
                score[actor] += 1 / len(index.aliases[key])
        ranked = [entry for entry in score.most_common() if entry[0].id not in claimed][:2]
        if not ranked or ranked[0][1] < 2 or (len(ranked) == 2 and ranked[0][1] == ranked[1][1]):
            return None
        return ranked[0][0]

    for find in (by_name, by_identifiers):
        for row in adversaries:
            actor = None if row["url"] in matched else find(row)
            if actor and actor.id not in claimed:
                matched[row["url"]] = actor
                claimed.add(actor.id)
    return matched


async def import_crowdstrike(db, adversaries):
    index = EntityIndex(db, Actor, (await db.scalars(select(Actor))).all())
    evidence = {e.entity_id: e for e in await db.scalars(
        select(EntityEvidence).where(EntityEvidence.kind == "actor"))}
    previous = {evidence[a.id].details.get(SOURCE, {}).get("url"): a
                for a in index.names.values() if a.id in evidence}
    previous.pop(None, None)
    matched = match_actors(adversaries, index, previous)
    published = {}
    for row in adversaries:
        actor = matched.get(row["url"])
        if actor is None:
            actor = Actor(id=uuid.uuid4(), name=row["name"], aliases=[], source=SOURCE)
            db.add(actor)
            index.names.setdefault(index.key(actor.name), actor)
        for field, value in (("origin_country", _origin(row["origin"])),
                             ("motivation", _motivation(row["motivation"], row["objective"])),
                             ("description", row["description"])):
            # Fill gaps in other providers' records without replacing their text.
            # ATT&CK publishes no origin, so its records only hold a guess.
            guess = field == "origin_country" and actor.source == "mitre_attack"
            if value and (actor.source == SOURCE or guess or not getattr(actor, field)):
                setattr(actor, field, value)
        published[actor.id] = (actor, row)

    for actor, row in published.values():
        # Vendors draw boundaries differently: skip names that belong to another record.
        aliases = [name for name in [row["name"], *row["aliases"]]
                   if index.names.get(index.key(name), actor) is actor and index.key(name) != index.key(actor.name)]
        known = {a.casefold() for a in actor.aliases or []}
        actor.aliases = [*(actor.aliases or []), *(a for a in dict.fromkeys(aliases) if a.casefold() not in known)]
        if actor.id not in evidence:
            evidence[actor.id] = EntityEvidence(entity_id=actor.id, kind="actor", details={})
            db.add(evidence[actor.id])
        row["terms"] = aliases
    for uid, stored in evidence.items():
        details = {k: v for k, v in stored.details.items() if k != SOURCE}
        references = [r for r in details.get("references", []) if r.get("source") != SOURCE]
        if uid in published:
            row = published[uid][1]
            details[SOURCE] = {k: row[k] for k in ("name", "url", "countries", "sectors", "terms")}
            references = merge_rows(references, [
                {"title": f"CrowdStrike: {row['name']}", "url": row["url"], "source": SOURCE}], "url")
        if references or "references" in details:
            details["references"] = references
        stored.details = details
    await db.flush()
    return dict(matched=len(matched), inserted=len(adversaries) - len(matched))


async def purge(db) -> dict:
    """Remove what this connector stored: its evidence, its references, and actors only it created.

    Fields it filled in on other providers' actor records (aliases, descriptions) carry no
    provenance and cannot be separated. Re-importing ATT&CK and Malpedia refreshes their own fields.
    """
    cleaned = 0
    for stored in await db.scalars(select(EntityEvidence).where(EntityEvidence.kind == "actor")):
        details = dict(stored.details or {})
        references = [r for r in details.get("references", []) if r.get("source") != SOURCE]
        if SOURCE in details or len(references) != len(details.get("references", [])):
            details.pop(SOURCE, None)
            if "references" in details:
                details["references"] = references
            stored.details = details
            cleaned += 1
    from app.models import Campaign, IOC, Malware
    removed = 0
    for actor in await db.scalars(select(Actor).where(Actor.source == SOURCE)):
        used = any([await db.scalar(select(model.id).where(model.actor_id == actor.id).limit(1))
                    for model in (Campaign, IOC, Malware)])
        if not used:
            await db.execute(delete(EntityEvidence).where(EntityEvidence.entity_id == actor.id))
            await db.delete(actor)
            removed += 1
    await db.flush()
    return dict(evidence_cleaned=cleaned, actors_removed=removed)


async def run_crowdstrike_ingest(url: str) -> dict:
    logger.info("Starting CrowdStrike adversary ingest")
    base_url = url.rstrip("/") + "/"
    limit = asyncio.Semaphore(3)
    async with fetch_client(timeout=30, headers={"User-Agent": "Lookout-ThreatIntel/1.0"}) as client:
        adversaries = parse_index((await fetch(client, base_url, expect="html")).text, base_url)

        async def load(row):
            async with limit:
                return row | parse_panel((await fetch(client, row["panel"], expect="html")).text)

        # Without its aliases an adversary could be duplicated, so any failure stops the import.
        adversaries = await asyncio.gather(*map(load, adversaries))

    async with AsyncSessionLocal() as db:
        result = await import_crowdstrike(db, adversaries)
        await db.commit()
    logger.info("CrowdStrike ingest complete: %(matched)d actors matched, %(inserted)d inserted", result)
    return result
