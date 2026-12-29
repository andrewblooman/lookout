"""Import report metadata and defensive observables. Never retrieve attached binaries."""

import asyncio
from collections import defaultdict
import logging
import re
import uuid
from urllib.parse import quote

import httpx

from app.services.ingest.fetch import fetch, fetch_client
from sqlalchemy import select

from app.db.session import AsyncSessionLocal
from app.models import Campaign, EntityEvidence, Malware, Actor

REPO = "CyberMonitor/APT_CyberCriminal_Campagin_Collections"
ARCHIVE = f"https://github.com/{REPO}"
logger = logging.getLogger(__name__)
SIMPLE = re.compile(r"^\[([a-z0-9-]+):([\w.'-]+)\s*=\s*'([^']+)'\]$", re.I)
TYPES = {
    "domain-name": "domain",
    "ipv4-addr": "ip",
    "ipv6-addr": "ip",
    "url": "url",
    "sha256": "hash-sha256",
    "sha1": "hash-sha1",
    "md5": "hash-md5",
}


def parse_report(bundle):
    objects = bundle.get("objects", [])
    report = next((o for o in objects if o.get("type") == "report"), None)
    if not report:
        return {}
    refs = set(report.get("object_refs", []))
    techniques, indicators = {}, set()
    for obj in objects:
        if obj.get("id") not in refs or obj.get("revoked"):
            continue
        if obj.get("type") == "attack-pattern":
            name = obj.get("name", "")
            match = re.search(r"\bT\d{4}(?:\.\d{3})?\b", name)
            if match:
                code = match.group()
                techniques[code] = dict(
                    code=code, name=name.replace(code, "").strip(" -")
                )
        if obj.get("type") == "indicator" and (
            m := SIMPLE.fullmatch(obj.get("pattern", ""))
        ):
            kind, field, value = m.groups()
            key = (
                field.split(".")[-1].strip("'").lower().replace("-", "")
                if kind == "file"
                else kind
            )
            if key in TYPES and 0 < len(value) <= 2048:
                indicators.add((TYPES[key], value))
    return dict(
        title=report.get("name"),
        techniques=list(techniques.values()),
        indicators=[dict(type=t, value=v) for t, v in sorted(indicators)[:1000]],
        indicator_count=len(indicators),
    )


async def link_published_entities(db, campaign, evidence):
    """Curated attribution from the linked Talos report, never inferred from a slug."""
    if evidence.details.get("terms") != ["SneakyChef", "SugarGh0st"]:
        return
    source = evidence.details["references"][0]
    actor = await db.scalar(select(Actor).where(Actor.name == "SneakyChef"))
    if not actor:
        actor = Actor(
            id=uuid.uuid5(uuid.NAMESPACE_URL, source["url"] + "#actor"),
            name="SneakyChef",
            source="Cisco Talos",
            motivation="espionage",
            description=evidence.details["summary"],
        )
        db.add(actor)
        await db.flush()
    if not campaign.actor_id:
        campaign.actor_id = actor.id
    if not campaign.target_sectors:
        campaign.target_sectors = ["Government"]
    family = await db.scalar(select(Malware).where(Malware.name == "SugarGh0st"))
    if not family:
        family = Malware(
            id=uuid.uuid5(uuid.NAMESPACE_URL, source["url"] + "#malware"),
            name="SugarGh0st",
            category="rat",
            source="Cisco Talos",
            description=evidence.details["summary"],
            actor_id=actor.id,
            campaign_id=campaign.id,
        )
        db.add(family)
    for entity, kind in [(actor, "actor"), (family, "malware")]:
        if not await db.get(EntityEvidence, entity.id):
            db.add(
                EntityEvidence(
                    entity_id=entity.id, kind=kind, details={"references": [source]}
                )
            )


async def refresh_archive():
    async with fetch_client(timeout=30) as client:
        response = await fetch(
            client, f"https://api.github.com/repos/{REPO}/git/trees/master?recursive=1", expect="json"
        )
        tree = defaultdict(list)
        for item in response.json()["tree"]:
            parts = item["path"].split("/")
            if len(parts) == 3 and item["type"] == "blob":
                tree[parts[1].replace("_", " ")].append(item)

        async with AsyncSessionLocal() as db:
            records = list(
                await db.scalars(
                    select(Campaign).where(Campaign.source == "apt_campaigns")
                )
            )
            known = {
                e.entity_id: e
                for e in await db.scalars(
                    select(EntityEvidence).where(EntityEvidence.kind == "campaign")
                )
            }
            semaphore = asyncio.Semaphore(3)

            async def collect(c):
                if not c.start_date:
                    return False
                key = c.start_date.strftime("%Y.%m.%d.") + c.name
                files = tree.get(key, [])
                if not files:
                    return False
                folder = files[0]["path"].rsplit("/", 1)[0]
                sources = [
                    {
                        "title": "CyberMonitor report archive",
                        "url": f"{ARCHIVE}/tree/master/{quote(folder)}",
                    }
                ]
                pdf = next(
                    (f for f in files if f["path"].lower().endswith(".pdf")), None
                )
                details = {"references": sources}
                if pdf:
                    details["title"] = pdf["path"].split("/")[-1][:-4].replace("_", " ")
                evidence = known.get(c.id) or EntityEvidence(
                    entity_id=c.id, kind="campaign"
                )
                for f in files:
                    if (
                        not f["path"].lower().endswith(".json")
                        or f.get("size", 0) > 2_000_000
                    ):
                        continue
                    if (evidence.details or {}).get("revision") == f["sha"]:
                        return True
                    try:
                        async with semaphore:
                            result = await fetch(
                                client, f"https://raw.githubusercontent.com/{REPO}/master/{quote(f['path'])}",
                                expect="json",
                            )
                            parsed = parse_report(result.json())
                        if parsed:
                            details.update(parsed, revision=f["sha"])
                            sources.append(
                                {
                                    "title": "Archived STIX report",
                                    "url": f"{ARCHIVE}/blob/master/{quote(f['path'])}",
                                }
                            )
                            break
                    except (httpx.HTTPError, ValueError, AttributeError, TypeError):
                        logger.warning("Report metadata unavailable for %s", c.id)
                        if evidence.details:
                            return False
                if folder == "2024/2024.06.21.sneakychef-sugarghost-rat":
                    sources.insert(
                        0,
                        {
                            "title": "Cisco Talos · 21 June 2024",
                            "url": "https://blog.talosintelligence.com/sneakychef-sugargh0st-rat/",
                        },
                    )
                    details.update(
                        summary="Cisco Talos attributed this espionage activity to SneakyChef. The report describes SugarGh0st campaigns targeting government agencies, including foreign ministries, across Asia and EMEA.",
                        terms=["SneakyChef", "SugarGh0st"],
                        sectors=["Government"],
                    )
                evidence.details = details
                db.add(evidence)
                return True

            processed = await asyncio.gather(*(collect(c) for c in records))
            for c in records:
                if (
                    c.status == "active"
                    and not c.end_date
                    and not c.actor_id
                    and not c.description
                ):
                    c.status = "unknown"
            for c in records:
                if c.name == "sneakychef-sugarghost-rat":
                    await db.flush()
                    evidence = await db.get(EntityEvidence, c.id)
                    if evidence:
                        await link_published_entities(db, c, evidence)
            await db.commit()
            return sum(processed)
