"""Source evidence and local pivots shared by actor, malware and campaign records."""

import re
import uuid
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func, select, or_
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.organisation import profile
from app.db.session import get_db
from app.models import Actor, Campaign, EntityEvidence, IOC, Malware, NewsArticle
from app.services.lifecycle import columns, present, observed
from app.services.relevance import mentions, sql_mentions
from app.services.ingest.campaign_store import merge_rows

router = APIRouter(prefix="/evidence", tags=["evidence"])
SECTORS = [
    "Financial services | financial sector | financial sectors | financial institutions | banks | banking",
    "Healthcare | health care",
    "Telecommunications | telecoms",
    "Government | governments",
    "Retail",
    "Hospitality",
    "Manufacturing",
    "Technology | technology companies",
    "Gaming",
    "Energy",
    "Education",
    "Defence | defense",
    "Managed services | managed service provider",
]


@router.get("/{kind}/{uid}")
async def evidence(kind: str, uid: uuid.UUID, db: AsyncSession = Depends(get_db)):
    model = {"actor": Actor, "campaign": Campaign, "malware": Malware}.get(kind)
    item = await db.get(model, uid) if model else None
    if item is None:
        raise HTTPException(404, "Unknown record")
    stored = await db.get(EntityEvidence, uid)
    details = stored.details if stored else {}
    org = await profile(db)
    description = item.description or details.get("summary", "")
    clean = re.sub(r"\(Citation:[^)]*\)|\]\(https?://[^)]*\)", "", description)
    text = " ".join([clean, details.get("title") or "", *details.get("platforms", [])])
    names = [
        item.name,
        *(getattr(item, "aliases", []) or []),
        *details.get("terms", []),
    ]
    names = [v for v in dict.fromkeys(names) if len(v) >= 4 and "|" not in v][:20]
    leads = []
    if kind == "campaign":
        # Headline matches are navigation hints. Never set attribution from these.
        headline = item.name + " " + (details.get("title") or "")
        for entity, category in [(Actor, "actor"), (Malware, "malware")]:
            for uid2, name, aliases in await db.execute(
                select(entity.id, entity.name, entity.aliases)
            ):
                for term in [name, *(aliases or [])]:
                    if len(term) >= 4 and re.search(
                        r"(?<!\w)" + re.escape(term) + r"(?!\w)", headline, re.I
                    ):
                        leads.append({"id": str(uid2), "name": name, "kind": category})
                        names.append(term)
                        break
    news = []
    if names:
        query = select(NewsArticle).where(
            sql_mentions(
                names, func.concat_ws(" ", NewsArticle.title, NewsArticle.summary)
            )
        )
        for article in await db.scalars(
            query.order_by(NewsArticle.published_at.desc().nullslast()).limit(15)
        ):
            news.append(
                dict(
                    title=article.title,
                    url=article.url,
                    date=article.published_at,
                    publisher=article.source_name,
                )
            )
    links = {row["id"]: row for row in details.get("links", [])}
    crowdstrike = details.get("crowdstrike", {})
    sectors = {*details.get("sectors", []), *crowdstrike.get("sectors", [])}
    regions, organisations = set(crowdstrike.get("countries", [])), set()

    def connect(obj, category):
        if obj and obj.id != uid:
            links[str(obj.id)] = dict(id=str(obj.id), name=obj.name, kind=category)

    # Campaigns that publish a link to this record.
    linked = Campaign.id.in_(
        select(EntityEvidence.entity_id).where(
            EntityEvidence.kind == "campaign",
            EntityEvidence.details["links"].contains([{"id": str(uid)}]),
        )
    )
    campaigns = []
    if kind == "campaign":
        campaigns = [item]
    elif kind == "actor":
        campaigns = list(
            await db.scalars(select(Campaign).where(or_(Campaign.actor_id == uid, linked)))
        )
        # Reports on attributed campaigns are often the only sources for an actor.
        reports = list(details.get("references", []))
        for row in await db.scalars(select(EntityEvidence.details["references"]).where(
                EntityEvidence.entity_id.in_([c.id for c in campaigns]))):
            reports = merge_rows(reports, row or [], "url")
        details = {**details, "references": reports}
        for family in await db.scalars(select(Malware).where(Malware.actor_id == uid)):
            connect(family, "malware")
    else:
        campaigns = list(
            await db.scalars(
                select(Campaign).where(or_(Campaign.id == item.campaign_id, linked))
            )
        )
    if getattr(item, "actor_id", None):
        connect(await db.get(Actor, item.actor_id), "actor")
    for campaign in campaigns:
        connect(campaign, "campaign")
        sectors.update(campaign.target_sectors or [])
        regions.update(campaign.target_regions or [])
        organisations.update(campaign.affected_organizations or [])
    if kind == "campaign":
        for family in await db.scalars(
            select(Malware).where(Malware.campaign_id == uid)
        ):
            connect(family, "malware")
    direct = {"actor": IOC.actor_id == uid, "campaign": IOC.campaign_id == uid}.get(
        kind
    )
    campaign_ids = {c.id for c in campaigns}
    if kind == "malware" and campaign_ids:
        direct = IOC.campaign_id.in_(campaign_ids)
    archived = details.get("indicators", [])
    archive_pairs = {(i["type"], i["value"]) for i in archived}
    terms = sorted(
        {
            form
            for name in names
            for form in (
                name,
                name.lower(),
                name.upper(),
                name.replace(" ", "-").lower(),
            )
        }
    )
    conditions = [IOC.tags.op("&&")(terms)]
    if direct is not None:
        conditions.append(direct)
    if archived:
        conditions.append(IOC.value.in_([i["value"] for i in archived]))
    query = select(*columns, func.count().over()).where(or_(*conditions))
    if direct is not None:
        query = query.order_by(direct.desc().nullslast())
    rows = (await db.execute(query.order_by(observed.desc()).limit(100))).all()
    iocs = await present(db, [row[:4] for row in rows])
    matches = []
    for i in iocs:
        if (kind == "actor" and i.actor_id == uid) or (
            kind == "campaign" and i.campaign_id == uid
        ):
            reason = "Direct link"
        elif kind == "malware" and i.campaign_id in campaign_ids:
            reason = "Shared campaign"
        elif (i.type, i.value) in archive_pairs:
            reason = "Report value"
        else:
            reason = "Tag · " + ", ".join(t for t in (i.tags or []) if t in terms)
        matches.append(
            dict(
                id=i.id,
                type=i.type,
                value=i.value,
                status=i.status,
                sources=i.sources,
                reason=reason,
            )
        )
    return dict(
        **details,
        external_id=stored.external_id if stored else None,
        news=news,
        leads=[lead for lead in leads if lead["id"] not in links],
        related=list(links.values()),
        targets=sorted(sectors),
        regions=sorted(regions),
        organisations=sorted(organisations),
        sector_mentions=mentions(SECTORS, clean),
        relevance=mentions(org.stack, text) + mentions(org.priorities, text),
        local_iocs=matches,
        local_total=rows[0][-1] if rows else 0,
    )
