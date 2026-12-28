"""Evidence-linked neighbourhoods derived from stored intelligence."""

import uuid
from datetime import datetime, timezone, timedelta

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.session import get_db
from app.models import (
    Actor,
    Campaign,
    IOC,
    CVE,
    Malware,
    NewsArticle,
    Report,
)

from app.schemas.graph import GraphData, GraphEdge, GraphNode
from app.services.lifecycle import status

router = APIRouter(prefix="/graph", tags=["graph"])


EDGE_LIMIT = 100
ROOT_LIMIT = 30


# The lookup key is the UUID itself for direct links, or a type-specific
# name UUID for mentions. Reject ambiguous aliases even on reverse traversal.
def edge_query(scoped, dated):
    restrict = """(e.src = ANY(CAST(:roots AS uuid[])) OR e.dst = ANY(ARRAY
        (SELECT lookup FROM graph_names WHERE id = ANY(CAST(:roots AS uuid[])))))"""
    recent = "AND e.stamp >= :cutoff" if dated else ""
    newer = "AND other.stamp >= :cutoff" if dated else ""
    # Choose a winner before LIMIT. A stored link may be older than a
    # derived link, or refer directly to an entity mentioned by alias.
    candidates = f"""
        SELECT e.src, dest.id AS target, e.relation, e.evidence, e.stamp, e.confidence
        FROM graph_edges e
        CROSS JOIN LATERAL (
            SELECT DISTINCT id FROM graph_names WHERE lookup=e.dst LIMIT 1
        ) dest
        WHERE {restrict if scoped else "e.relation = categories.relation"} {recent}
          AND EXISTS (SELECT FROM graph_names WHERE id=e.src)
          AND NOT EXISTS (SELECT FROM graph_names WHERE lookup=e.dst AND id<>dest.id)
          AND e.seq = (
              SELECT other.seq FROM graph_edges other
              WHERE other.src=e.src AND other.relation=e.relation {newer}
              AND other.dst IN (SELECT lookup FROM graph_names WHERE id=dest.id)
              AND NOT EXISTS (SELECT FROM graph_names
                              WHERE lookup=other.dst AND id<>dest.id)
              ORDER BY (other.origin='relationships') DESC,
                       (other.origin='entity_evidence') DESC,
                       other.stamp DESC NULLS LAST, other.seq DESC LIMIT 1
          )
        ORDER BY e.stamp DESC NULLS LAST, e.seq DESC LIMIT :probe
    """
    if scoped:
        return text(candidates)
    # Jump between indexed relation values rather than scanning all edges
    # to discover categories. Each lateral scan can stop after one page.
    return text(f"""
        WITH RECURSIVE categories(relation, n) AS (
            (SELECT relation, 1 FROM graph_edges ORDER BY relation LIMIT 1)
            UNION ALL
            SELECT next.relation, n+1 FROM categories c
            CROSS JOIN LATERAL (
                SELECT relation FROM graph_edges WHERE relation > c.relation
                ORDER BY relation LIMIT 1
            ) next WHERE n < :probe
        )
        SELECT page.* FROM categories CROSS JOIN LATERAL ({candidates}) page
        ORDER BY row_number() OVER (
            PARTITION BY page.relation ORDER BY page.stamp DESC NULLS LAST,page.src,page.target
        ), page.stamp DESC NULLS LAST, page.src, page.target
        LIMIT :probe
    """)


async def load_nodes(db, ids):
    nodes = {}

    def add(uid, kind, label, **meta):
        nodes[uid] = GraphNode(id=str(uid), type=kind, label=label, meta=meta)

    for model, kind in ((Actor, "actor"), (Malware, "malware")):
        for entity in await db.scalars(select(model).where(model.id.in_(ids))):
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
    for c in await db.scalars(select(Campaign).where(Campaign.id.in_(ids))):
        add(
            c.id,
            "campaign",
            c.name,
            status=c.status,
            source=c.source,
            start=c.start_date,
            end=c.end_date,
        )
    for report in await db.scalars(select(Report).where(Report.id.in_(ids))):
        add(
            report.id,
            "report",
            report.title,
            status=report.status,
            tlp=report.tlp_level,
        )
    for item, state in await db.execute(select(IOC, status).where(IOC.id.in_(ids))):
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
    for cve in await db.scalars(select(CVE).where(CVE.id.in_(ids))):
        add(
            cve.id,
            "cve",
            cve.cve_id,
            severity=cve.severity,
            kev=cve.kev_status,
            source=cve.source,
        )
    for article in await db.scalars(select(NewsArticle).where(NewsArticle.id.in_(ids))):
        add(
            article.id,
            "article",
            article.title,
            source=article.source_name,
            url=article.url,
            published=article.published_at,
        )
    if missing := ids - nodes.keys():
        for uid, kind, label in await db.execute(
            text("""
            SELECT DISTINCT ON (id) id, kind, label FROM graph_names
            WHERE id=ANY(CAST(:ids AS uuid[])) AND id=lookup
            ORDER BY id,label LIMIT :size
        """),
            dict(ids=list(missing), size=len(missing)),
        ):
            add(uid, kind, label)
    return nodes


@router.get("", response_model=GraphData)
async def get_graph(
    q: str = Query("", max_length=150),
    focus: uuid.UUID | None = None,
    days: int = Query(0, ge=0, le=3650),
    db: AsyncSession = Depends(get_db),
):
    cutoff = datetime.now(timezone.utc) - timedelta(days=days) if days else None
    needle = q.strip()
    roots = [focus] if focus else []
    truncated = False
    if needle and not focus:
        roots = list(
            await db.scalars(
                text("""
            SELECT id FROM graph_names WHERE casefold(label) LIKE :pattern ESCAPE '!'
            GROUP BY id ORDER BY bool_or(casefold(label)=:needle) DESC,id LIMIT :probe
        """),
                dict(
                    pattern="%"
                    + needle.casefold()
                    .replace("!", "!!")
                    .replace("%", "!%")
                    .replace("_", "!_")
                    + "%",
                    needle=needle.casefold(),
                    probe=ROOT_LIMIT + 1,
                ),
            )
        )
        truncated = len(roots) > ROOT_LIMIT
        roots = roots[:ROOT_LIMIT]
        if not roots:
            return GraphData(nodes=[], edges=[])

    rows = list(
        await db.execute(
            edge_query(bool(roots), bool(days)),
            dict(roots=roots, cutoff=cutoff, probe=EDGE_LIMIT + 1),
        )
    )
    shown = rows[:EDGE_LIMIT]
    ids = {uid for row in shown for uid in (row.src, row.target)}
    if not days:
        ids.update(roots)
    nodes = await load_nodes(db, ids) if ids else {}
    return GraphData(
        nodes=[nodes[k] for k in sorted(nodes)],
        edges=[
            GraphEdge(
                source=str(r.src),
                target=str(r.target),
                type=r.relation,
                evidence=r.evidence,
                observed_at=r.stamp,
                confidence=r.confidence,
            )
            for r in shown
            if r.src in nodes and r.target in nodes
        ],
        truncated=truncated or len(rows) > EDGE_LIMIT,
    )
