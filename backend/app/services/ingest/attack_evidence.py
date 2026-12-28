"""Project STIX software and explicit ATT&CK usage links into local profiles."""

from collections import defaultdict
import re

from sqlalchemy import select

from app.models import Actor, Malware, EntityEvidence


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
    usage = defaultdict(dict)
    linked = defaultdict(dict)
    for rel in objects.values():
        if rel.get("type") != "relationship" or rel.get("relationship_type") != "uses":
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
        evidence.details = dict(
            created=obj.get("created"),
            modified=obj.get("modified"),
            platforms=obj.get("x_mitre_platforms", []),
            references=references(obj),
            techniques=sorted(usage[oid].values(), key=lambda row: row["code"]),
            links=sorted(linked[oid].values(), key=lambda row: row["name"]),
        )
        db.add(evidence)
    return len(known)
