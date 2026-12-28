import uuid
from datetime import date, datetime, time, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import cast, func, literal, or_, select, String
from sqlalchemy.dialects.postgresql import JSONPATH
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.session import get_db
from app.models import Actor, Campaign, EntityEvidence, IOC, Malware
from app.schemas.campaign import CampaignList, CampaignMonth, CampaignOut

router = APIRouter(prefix="/campaigns", tags=["campaigns"])

details = EntityEvidence.details
# Text of linked names only, so a search never matches record identifiers.
linked_names = cast(func.jsonb_path_query_array(details, cast(literal("$.links[*].name"), JSONPATH)), String)
activity = func.coalesce(Campaign.end_date, Campaign.start_date)
# Aggregate once: iocs.campaign_id has no index and the table is large.
linked_iocs = (select(IOC.campaign_id, func.count().label("total")).where(IOC.campaign_id.is_not(None))
               .group_by(IOC.campaign_id).subquery())
# A title and a link alone are a bibliography entry, not a campaign record.
substantive = or_(
    func.length(func.coalesce(Campaign.description, details["summary"].astext, "")) >= 40,
    Campaign.actor_id.is_not(None),
    func.jsonb_array_length(func.coalesce(details["links"], func.jsonb_build_array())) > 0,
    func.coalesce(details["indicator_count"].as_integer(), 0) > 0,
    select(Malware.id).where(Malware.campaign_id == Campaign.id).correlate(Campaign).exists(),
    linked_iocs.c.total > 0,
)


def matching_campaigns(
    status: str | None = None,
    sector: str | None = None,
    region: str | None = None,
    q: str | None = None,
    actor_id: uuid.UUID | None = None,
    source: str | None = None,
    objective: str | None = None,
    attributed: bool = False,
):
    """Filters shared by the list and its trend."""
    query = (
        select(Campaign)
        .outerjoin(EntityEvidence, EntityEvidence.entity_id == Campaign.id)
        .outerjoin(Actor, Actor.id == Campaign.actor_id)
        .outerjoin(linked_iocs, linked_iocs.c.campaign_id == Campaign.id)
    )
    if status:
        query = query.where(Campaign.status == status)
    if sector:
        query = query.where(Campaign.target_sectors.any(sector))
    if region:
        query = query.where(Campaign.target_regions.any(region))
    if source:
        query = query.where(Campaign.source == source)
    if objective:
        query = query.where(Campaign.campaign_type.icontains(objective, autoescape=True))
    if q:
        query = query.where(or_(*(
            column.icontains(q, autoescape=True)
            for column in (Campaign.name, Campaign.description, details["title"].astext, Actor.name,
                           func.array_to_string(Actor.aliases, " "), linked_names)
        )))
    if actor_id:
        query = query.where(or_(Campaign.actor_id == actor_id,
                                details["links"].contains([{"id": str(actor_id)}])))
    if attributed:
        query = query.where(or_(Campaign.actor_id.is_not(None), details["links"].contains([{"kind": "actor"}])))
    return query


@router.get("/trend", response_model=list[CampaignMonth])
async def campaign_trend(
    months: int = Query(12, ge=2, le=120),
    include_sparse: bool = False,
    query=Depends(matching_campaigns),
    db: AsyncSession = Depends(get_db),
):
    """Campaigns per UTC month by start or report date, including empty months."""
    today = datetime.now(timezone.utc)
    last = today.year * 12 + today.month - 1
    window = [date(n // 12, n % 12 + 1, 1) for n in range(last - months + 1, last + 1)]
    if not include_sparse:
        query = query.where(substantive)
    month = func.date_trunc("month", func.timezone("UTC", Campaign.start_date))
    rows = await db.execute(
        query.with_only_columns(month, func.count(), maintain_column_froms=True)
        .where(month >= datetime.combine(window[0], time.min)).group_by(month)
    )
    counts = {stamp.date(): count for stamp, count in rows}
    return [CampaignMonth(month=m, count=counts.get(m, 0)) for m in window]


@router.get("", response_model=CampaignList)
async def list_campaigns(
    skip: int = Query(0, ge=0),
    limit: int = Query(20, ge=1, le=100),
    years: int = Query(0, ge=0, le=50),
    include_sparse: bool = False,
    query=Depends(matching_campaigns),
    db: AsyncSession = Depends(get_db),
):
    if years:
        query = query.where(activity >= datetime.now(timezone.utc) - timedelta(days=365 * years))
    matching = await db.scalar(select(func.count()).select_from(query.subquery()))
    shown = query.where(substantive)
    detailed = await db.scalar(select(func.count()).select_from(shown.subquery()))
    if not include_sparse:
        query = shown
    result = await db.execute(
        query.add_columns(details, Actor.name, activity, func.coalesce(linked_iocs.c.total, 0))
        .order_by(activity.desc().nullslast(), Campaign.created_at.desc(), Campaign.id)
        .offset(skip).limit(limit)
    )
    items = []
    for campaign, evidence, actor, last_activity, iocs in result:
        evidence = evidence or {}
        links = evidence.get("links", [])
        actors = [row["name"] for row in links if row["kind"] == "actor"]
        items.append(CampaignOut.model_validate(campaign).model_copy(update=dict(
            report_title=evidence.get("title"),
            indicator_count=evidence.get("indicator_count", 0) + iocs,
            technique_count=len(evidence.get("techniques", [])),
            actors=actors or ([actor] if actor else []),
            malware=[row["name"] for row in links if row["kind"] == "malware"],
            last_activity=last_activity,
        )))
    return CampaignList(total=(matching if include_sparse else detailed) or 0,
                        sparse=(matching or 0) - (detailed or 0), items=items)


@router.get("/{campaign_id}", response_model=CampaignOut)
async def get_campaign(campaign_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Campaign).where(Campaign.id == campaign_id))
    campaign = result.scalar_one_or_none()
    if not campaign:
        raise HTTPException(status_code=404, detail="Campaign not found")
    return campaign
