import uuid
from typing import Literal
from pydantic import BaseModel, Field
from app.models.ioc import IOCReview, IOCSource
from app.services.lifecycle import columns, status, confidence, present, expiry, observed
from fastapi import APIRouter, Depends, Query, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, case

from app.core.auth import Identity, require
from app.db.session import get_db
from app.models import IOC
from app.schemas.ioc import IOCOut, IOCList, IOCSummary
from app.services.ioc_types import equivalent_ioc_types, normalize_ioc_type

router = APIRouter(prefix="/iocs", tags=["iocs"])


@router.get("/summary", response_model=IOCSummary)
async def ioc_summary(db: AsyncSession = Depends(get_db)):
    rows = await db.execute(select(IOC.type, func.count()).group_by(IOC.type))
    by_type: dict[str, int] = {}
    for ioc_type, count in rows:
        normalized_type = normalize_ioc_type(ioc_type)
        by_type[normalized_type] = by_type.get(normalized_type, 0) + count
    return IOCSummary(by_type=by_type, total=sum(by_type.values()))


@router.get("", response_model=IOCList)
async def list_iocs(
    skip: int = Query(0, ge=0),
    limit: int = Query(20, ge=1, le=100),
    type: str | None = None,
    state: Literal["active", "aging", "expired", "retired", "allowlisted", "false_positive"] | None = None,
    corroborated: bool = False,
    min_confidence: int = Query(0, ge=0, le=100),
    q: str | None = Query(None, min_length=3, max_length=500),
    actor_id: uuid.UUID | None = None,
    campaign_id: uuid.UUID | None = None,
    db: AsyncSession = Depends(get_db),
):
    query = select(*columns)
    if corroborated:
        original = case((IOC.source.in_(["urlhaus", "urlhaus_api", "urlhaus_urls"]), "URLhaus"), else_=IOC.source)
        query = query.where(select(IOCSource.ioc_id).where(
            IOCSource.ioc_id == IOC.id, IOCSource.provider != original).exists())
    if state:
        query = query.where(status == state)
    if type:
        query = query.where(IOC.type.in_(equivalent_ioc_types(type)))
    if min_confidence > 0:
        query = query.where(confidence >= min_confidence, status.in_(["active", "aging"]))
    if q:
        # Served by the trigram index ix_iocs_value_trgm. Wildcards in the search are literal.
        escaped = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        query = query.where(IOC.value.ilike(f"%{escaped}%", escape="\\"))
    if actor_id:
        query = query.where(IOC.actor_id == actor_id)
    if campaign_id:
        query = query.where(IOC.campaign_id == campaign_id)

    total = await db.scalar(select(func.count()).select_from(query.subquery()))
    result = await db.execute(query.offset(skip).limit(limit).order_by(IOC.confidence.desc(), IOC.last_seen.desc().nullslast(), IOC.id))
    items = await present(db, result.all())
    return IOCList(total=total or 0, items=items)


@router.get("/lifecycle")
async def lifecycle(db: AsyncSession = Depends(get_db)):
    rows = await db.execute(select(status.label("state"), func.count()).select_from(IOC).group_by("state"))
    return dict(rows.all())


@router.get("/quality")
async def source_quality(db: AsyncSession = Depends(get_db)):
    # Original attribution only. Corroborating sources have a different collection window.
    count = func.count()
    fresh = func.count().filter(expiry > func.now())
    dated = func.count().filter(IOC.last_seen.is_not(None) | IOC.first_seen.is_not(None))
    rows = await db.execute(select(IOC.source, count, fresh, dated, func.max(observed))
                            .group_by(IOC.source).order_by(count.desc()))
    return [dict(source=name or "Unknown", total=n, fresh=f, dated=d, latest=stamp,
                 score=round(100 * (0.7 * f + 0.3 * d) / n)) for name, n, f, d, stamp in rows]


@router.get("/{ioc_id}", response_model=IOCOut)
async def get_ioc(ioc_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    row = (await db.execute(select(*columns).where(IOC.id == ioc_id))).first()
    if not row:
        raise HTTPException(404, "IOC not found")
    return (await present(db, [row]))[0]


class Review(BaseModel):
    decision: Literal["automatic", "retired", "allowlisted", "false_positive"]
    reason: str = Field(min_length=1, max_length=500, pattern=r"\S")


@router.get("/{ioc_id}/history")
async def history(ioc_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    item = await get_ioc(ioc_id, db)
    sources = await db.scalars(select(IOCSource).where(IOCSource.ioc_id == ioc_id))
    reviews = await db.scalars(select(IOCReview).where(IOCReview.ioc_id == ioc_id).order_by(IOCReview.id.desc()))
    return {"ioc": item, "sources": sources.all(), "reviews": reviews.all()}


@router.post("/{ioc_id}/review")
async def review(ioc_id: uuid.UUID, data: Review, db: AsyncSession = Depends(get_db),
                 identity: Identity = Depends(require("analyst"))):
    if not await db.get(IOC, ioc_id):
        raise HTTPException(404, "IOC not found")
    db.add(IOCReview(ioc_id=ioc_id, decision=data.decision, reason=data.reason.strip(), reviewer=identity.name))
    await db.commit()
    return await history(ioc_id, db)
