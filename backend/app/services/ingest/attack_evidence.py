"""Project STIX software and explicit ATT&CK usage links into local profiles."""

from collections import defaultdict
import re

from sqlalchemy import select

from app.models import Actor, Malware, EntityEvidence
from app.services.ingest.campaign_store import entity_link, merge_rows, store_campaigns
from app.services.lifecycle import parse_timestamp


def external(obj):
    return next(
        (
            r.get("external_id")
            for r in obj.get("external_references", [])
            if r.get("source_name") == "mitre-attack"
        ),
        None,
    )


def references(obj):
    return [
        {"title": r.get("source_name") or r["url"], "url": r["url"]}
        for r in obj.get("external_references", [])
        if r.get("url", "").startswith("https://")
    ]


def category(description):
    for keyword, result in [
        ("ransomware", "ransomware"),
        ("remote access trojan", "rat"),
        ("backdoor", "backdoor"),
        ("stealer", "stealer"),
        ("worm", "worm"),
        ("loader", "loader"),
        ("rootkit", "rootkit"),
    ]:
        if re.search(r"\b" + keyword + r"\b", description[:300], re.I):
            return result
    return None


async def import_attack_evidence(db, bundle):
    objects = {
        o["id"]: o
        for o in bundle["objects"]
        if o.get("id") and not o.get("revoked") and not o.get("x_mitre_deprecated")
    }
    actors = {
        a.mitre_group_id: a for a in await db.scalars(select(Actor)) if a.mitre_group_id
    }
    previous = {
        e.entity_id: e
        for e in await db.scalars(
            select(EntityEvidence).where(EntityEvidence.kind.in_(["actor", "malware"]))
        )
    }
    malware = {m.id: m for m in await db.scalars(select(Malware))}
    known = {
        e.external_id: malware[e.entity_id]
        for e in previous.values()
        if e.entity_id in malware
    }
    local = {}
    for oid, obj in objects.items():
        code = external(obj)
        if not code:
            continue
        if obj["type"] == "intrusion-set" and code in actors:
            local[oid] = actors[code]
        if obj["type"] == "malware" and obj.get("name"):
            family = known.get(code)
            if family is None:
                family = Malware(source="mitre_attack")
                db.add(family)
                known[code] = family
            family.name = obj["name"]
            family.description = obj.get("description", "")
            family.category = category(family.description)
            family.aliases = [
                a
                for a in obj.get("x_mitre_aliases", obj.get("aliases", []))
                if a.casefold() != family.name.casefold()
            ]
            local[oid] = family
    await db.flush()
    campaigns = {oid: o for oid, o in objects.items()
                 if o["type"] == "campaign" and external(o) and o.get("name")}
    campaign_links, campaign_tools = defaultdict(dict), defaultdict(set)
    usage = defaultdict(dict)
    linked = defaultdict(dict)
    for rel in objects.values():
        if rel.get("type") != "relationship":
            continue
        if rel["source_ref"] in campaigns and rel["target_ref"] in objects:
            source, target = rel["source_ref"], objects[rel["target_ref"]]
            if target["type"] == "attack-pattern" and external(target):
                usage[source][target["id"]] = dict(code=external(target), name=target["name"])
            elif target["type"] == "tool":
                campaign_tools[source].add(target["name"])
            elif target["id"] in local:
                campaign_links[source][target["id"]] = local[target["id"]]
            continue
        if rel.get("relationship_type") != "uses":
            continue
        src, dst = rel["source_ref"], rel["target_ref"]
        if src not in local or dst not in objects:
            continue
        target = objects[dst]
        if target["type"] == "attack-pattern" and external(target):
            usage[src][dst] = dict(code=external(target), name=target["name"])
        if (
            dst in local
            and isinstance(local[dst], Malware)
            and isinstance(local[src], Actor)
        ):
            for a, b in [(src, dst), (dst, src)]:
                linked[a][b] = dict(
                    id=str(local[b].id),
                    name=local[b].name,
                    kind="actor" if b == src else "malware",
                    date=rel.get("modified"),
                )
    for oid, entity in local.items():
        obj = objects[oid]
        kind = "actor" if isinstance(entity, Actor) else "malware"
        evidence = previous.get(entity.id) or EntityEvidence(
            entity_id=entity.id, kind=kind
        )
        evidence.external_id = external(obj)
        # Keep what other providers added. Their rows name a source; ATT&CK rows do not.
        before = evidence.details or {}
        added = {field: [row for row in before.get(field, []) if row.get("source")]
                 for field in ("references", "links")}
        terms = before.get("terms", [])
        if kind == "actor":
            known = {alias.casefold() for alias in entity.aliases or []}
            entity.aliases = [*(entity.aliases or []), *(t for t in dict.fromkeys(
                [*terms, *before.get("crowdstrike", {}).get("terms", [])]) if t.casefold() not in known)]
        evidence.details = dict(
            created=obj.get("created"),
            modified=obj.get("modified"),
            platforms=obj.get("x_mitre_platforms", []),
            terms=terms,
            **{key: before[key] for key in ("malpedia_id", "crowdstrike") if key in before},
            references=merge_rows(references(obj), added["references"], "url"),
            techniques=sorted(usage[oid].values(), key=lambda row: row["code"]),
            links=merge_rows(sorted(linked[oid].values(), key=lambda row: row["name"]), added["links"], "id"),
        )
        db.add(evidence)
    records = []
    for oid, obj in campaigns.items():
        started, ended = parse_timestamp(obj.get("first_seen")), parse_timestamp(obj.get("last_seen"))
        linked_entities = campaign_links[oid].values()
        attributed = {e.id for e in linked_entities if isinstance(e, Actor)}
        records.append((external(obj), dict(
            name=obj["name"],
            description=obj.get("description"),
            start_date=started,
            end_date=ended,
            actor_id=next(iter(attributed)) if len(attributed) == 1 else None,
        ), dict(
            created=obj.get("created"),
            modified=obj.get("modified"),
            terms=[a for a in obj.get("aliases", []) if a != obj["name"]],
            references=references(obj),
            techniques=sorted(usage[oid].values(), key=lambda row: row["code"]),
            tools=sorted(campaign_tools[oid]),
            links=sorted((entity_link(e, "actor" if isinstance(e, Actor) else "malware", ended or started)
                          for e in linked_entities), key=lambda row: (row["kind"], row["name"])),
        )))
    await store_campaigns(db, "mitre_attack", records)
    return len(known)
