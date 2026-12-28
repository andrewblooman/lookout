"""Evidence-linked neighbourhoods derived from stored intelligence."""

import uuid
from collections import defaultdict
from datetime import datetime, timezone, timedelta
from itertools import zip_longest

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select, or_
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.session import get_db
from app.models import (
    EntityEvidence,
    Actor,
    Campaign,
    IOC,
    Relationship,
    CVE,
    Malware,
    NewsArticle,
    Report,
)
from app.models.cve import CVEContext
from app.schemas.graph import GraphData, GraphEdge, GraphNode
from app.services.lifecycle import status

router = APIRouter(prefix="/graph", tags=["graph"])


def valid_ids(values):
    for value in values or []:
        try:
            yield uuid.UUID(value)
        except ValueError:
            continue


@router.get("", response_model=GraphData)
async def get_graph(
    q: str = Query("", max_length=150),
    focus: uuid.UUID | None = None,
    days: int = Query(0, ge=0, le=3650),
    db: AsyncSession = Depends(get_db),
):
    cutoff = datetime.now(timezone.utc) - timedelta(days=days) if days else None
    nodes, edges = {}, {}
    names = defaultdict(set)
    needle = q.strip().casefold()
    matches = set()

    def add(uid, kind, label, **meta):
        key = str(uid)
        nodes[key] = GraphNode(id=key, type=kind, label=label, meta=meta)
        if needle and needle in label.casefold():
            matches.add(key)

    def link(a, b, relation, evidence, stamp, confidence=None):
        if not a or not b or (cutoff and (not stamp or stamp < cutoff)):
            return
        edge = GraphEdge(
            source=str(a),
            target=str(b),
            type=relation,
            evidence=evidence,
            observed_at=stamp,
            confidence=confidence,
        )
        # Stored relationships load first and keep their evidence and confidence.
        edges.setdefault((edge.source, edge.target, relation), edge)

    def facet(label, kind):
        uid = uuid.uuid5(uuid.NAMESPACE_URL, f"lookout/{kind}/{label.casefold()}")
        add(uid, kind, label)
        return uid

    explicit = (
        await db.scalars(select(Relationship).order_by(Relationship.created_at.desc()))
    ).all()
    refs = {i for r in explicit for i in (r.source_id, r.target_id)}
    if focus:
        refs.add(focus)
    for r in explicit:
        link(
            r.source_id,
            r.target_id,
            r.relationship_type,
            f"Relationship {r.id}",
            r.created_at,
            r.confidence,
        )

    for model, kind in ((Actor, "actor"), (Malware, "malware")):
        for entity in await db.scalars(select(model)):
            add(
                entity.id,
                kind,
                entity.name,
                source=entity.source,
                aliases=entity.aliases,
                country=getattr(entity, "origin_country", None),
                first_seen=entity.first_seen,
                last_seen=entity.last_seen,
            )
            for name in [entity.name, *(entity.aliases or [])]:
                names[kind, name.casefold()].add(entity.id)
                if needle and needle in name.casefold():
                    matches.add(str(entity.id))
            if kind == "malware":
                for target, relation in [
                    (entity.actor_id, "attributed_to"),
                    (entity.campaign_id, "used_in"),
                ]:
                    link(
                        entity.id,
                        target,
                        relation,
                        entity.source or "Malware record",
                        entity.last_seen or entity.first_seen or entity.created_at,
                    )

    for uid, kind, code, related, reference in await db.execute(
        select(
            EntityEvidence.entity_id,
            EntityEvidence.kind,
            EntityEvidence.external_id,
            EntityEvidence.details["links"],
            EntityEvidence.details["references"][0]["url"].astext,
        ).where(EntityEvidence.kind.in_(["actor", "campaign"]))
    ):
        for entity in related or []:
            link(
                uid,
                entity["id"],
                "attributed_to" if entity["kind"] == "actor" else "uses",
                f"https://attack.mitre.org/groups/{code}/"
                if kind == "actor"
                else reference or "Campaign record",
                datetime.fromisoformat(entity["date"]) if entity.get("date") else None,
            )

    for c in await db.scalars(select(Campaign)):
        add(
            c.id,
            "campaign",
            c.name,
            status=c.status,
            source=c.source,
            start=c.start_date,
            end=c.end_date,
        )
        stamp = c.end_date or c.start_date or c.created_at
        link(c.id, c.actor_id, "attributed_to", c.source or "Campaign record", stamp)
        for kind, values in [
            ("sector", c.target_sectors),
            ("region", c.target_regions),
        ]:
            for value in values or []:
                link(
                    c.id,
                    facet(value, kind),
                    "targets",
                    c.source or "Campaign record",
                    stamp,
                )

    for report in await db.scalars(select(Report)):
        add(
            report.id,
            "report",
            report.title,
            status=report.status,
            tlp=report.tlp_level,
        )
        for values in [
            report.actor_ids,
            report.campaign_ids,
            report.ioc_ids,
            report.cve_ids,
        ]:
            for uid in valid_ids(values):
                refs.add(uid)
                link(
                    report.id,
                    uid,
                    "references",
                    report.title,
                    report.published_at or report.created_at,
                )

    ioc_filter = [
        IOC.actor_id.is_not(None),
        IOC.campaign_id.is_not(None),
        IOC.id.in_(refs),
    ]
    if needle:
        results = (
            select(IOC.id)
            .where(IOC.value.icontains(needle, autoescape=True))
            .order_by((IOC.value == q.strip()).desc(), IOC.id)
            .limit(30)
        )
        ioc_filter.append(IOC.id.in_(results))
    for item, state in await db.execute(select(IOC, status).where(or_(*ioc_filter))):
        add(
            item.id,
            "ioc",
            item.value,
            type=item.type,
            source=item.source,
            status=state,
            confidence=item.confidence,
            first_seen=item.first_seen,
            last_seen=item.last_seen,
        )
        for target, relation in [
            (item.actor_id, "attributed_to"),
            (item.campaign_id, "used_in"),
        ]:
            link(
                item.id,
                target,
                relation,
                item.source or "Indicator record",
                item.last_seen or item.first_seen or item.created_at,
            )

    recent = select(NewsArticle)
    if cutoff:
        # Older articles cannot contribute an edge, so do not load them.
        recent = recent.where(
            func.coalesce(NewsArticle.published_at, NewsArticle.created_at) >= cutoff
        )
    articles = (await db.scalars(recent)).all()
    identifiers = {vid for a in articles for vid in a.extracted_cves or []}
    criteria = [
        CVE.cve_id.in_(identifiers),
        CVE.id.in_(refs),
        CVEContext.terms.is_not(None),
    ]
    if needle:
        criteria.append(
            CVE.id.in_(
                select(CVE.id)
                .where(CVE.cve_id.icontains(needle, autoescape=True))
                .order_by(CVE.cve_id)
                .limit(30)
            )
        )
    vulnerabilities = {}
    for cve, ctx in await db.execute(
        select(CVE, CVEContext).outerjoin(CVEContext).where(or_(*criteria))
    ):
        vulnerabilities[cve.cve_id] = cve.id
        add(
            cve.id,
            "cve",
            cve.cve_id,
            severity=cve.severity,
            kev=cve.kev_status,
            source=cve.source,
        )
        if ctx:
            for pkg in ctx.packages or []:
                link(
                    cve.id,
                    facet(pkg, "package"),
                    "affects_package",
                    "OSV · check versions",
                    ctx.osv_checked,
                )

    for article in articles:
        add(
            article.id,
            "article",
            article.title,
            source=article.source_name,
            url=article.url,
            published=article.published_at,
        )
        stamp = article.published_at or article.created_at
        for kind, values in [
            ("actor", article.extracted_actors),
            ("malware", article.extracted_malware),
        ]:
            for name in values or []:
                ids = names[kind, name.casefold()]
                if len(ids) == 1:
                    link(article.id, next(iter(ids)), "mentions", article.url, stamp)
        for vid in article.extracted_cves or []:
            link(article.id, vulnerabilities.get(vid), "mentions", article.url, stamp)

    candidates = [e for e in edges.values() if e.source in nodes and e.target in nodes]
    candidates.sort(
        key=lambda e: e.observed_at.timestamp() if e.observed_at else 0, reverse=True
    )
    roots = {str(focus)} & nodes.keys() if focus else matches
    if focus or needle:
        candidates = [e for e in candidates if e.source in roots or e.target in roots]
    else:
        # Give each relationship category a place in the initial overview.
        groups = defaultdict(list)
        for edge in candidates:
            groups[edge.type].append(edge)
        candidates = [
            e for tier in zip_longest(*groups.values()) for e in tier if e is not None
        ]
    shown = candidates[:100]
    ids = {key for edge in shown for key in (edge.source, edge.target)}
    if not days:
        ids.update(sorted(roots)[:30])
    return GraphData(
        nodes=[nodes[k] for k in sorted(ids)],
        edges=shown,
        truncated=len(shown) < len(candidates)
        or len(roots) > 30
        or (not focus and not needle and len(shown) < len(edges)),
    )
