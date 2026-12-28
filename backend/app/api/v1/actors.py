import uuid
from fastapi import APIRouter, Depends, Query, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import cast, func, or_, select, String
from sqlalchemy.dialects.postgresql import JSONB

from app.db.session import get_db
from app.models import Actor, Campaign, EntityEvidence, IOC, Malware
from app.schemas.actor import ActorOut, ActorList, ActorCreate

router = APIRouter(prefix="/actors", tags=["actors"])

_links = func.coalesce(EntityEvidence.details["links"], func.jsonb_build_array())
_linked_ids = select(func.jsonb_array_elements(_links, type_=JSONB)["id"].astext)
# A name with only a reference is a bibliography entry, not an actor profile.
substantive = or_(
    func.length(func.coalesce(Actor.description, "")) >= 40,
    cast(Actor.id, String).in_(_linked_ids.where(EntityEvidence.kind == "campaign")),
    Actor.id.in_(select(EntityEvidence.entity_id).where(
        EntityEvidence.kind == "actor", func.jsonb_array_length(_links) > 0)),
    *(Actor.id.in_(select(model.actor_id).where(model.actor_id.is_not(None))) for model in (Campaign, Malware, IOC)),
)


@router.get("", response_model=ActorList)
async def list_actors(
    skip: int = Query(0, ge=0),
    limit: int = Query(20, ge=1, le=100),
    country: str | None = None,
    motivation: str | None = None,
    q: str | None = None,
    include_sparse: bool = False,
    db: AsyncSession = Depends(get_db),
):
    query = select(Actor)
    if country:
        query = query.where(Actor.origin_country == country.upper())
    if motivation:
        query = query.where(Actor.motivation == motivation)
    if q:
        query = query.where(
            or_(
                Actor.mitre_group_id == q.upper(),
                func.array_to_string(Actor.aliases, " ").icontains(q, autoescape=True),
                Actor.name.ilike(f"%{q}%"),
                Actor.description.ilike(f"%{q}%"),
            )
        )

    matching = await db.scalar(select(func.count()).select_from(query.subquery())) or 0
    shown = query.where(substantive)
    detailed = await db.scalar(select(func.count()).select_from(shown.subquery())) or 0
    if not include_sparse:
        query = shown
    result = await db.execute(query.offset(skip).limit(limit).order_by(Actor.name, Actor.id))
    return ActorList(total=matching if include_sparse else detailed, sparse=matching - detailed, items=result.scalars().all())


@router.get("/{actor_id}", response_model=ActorOut)
async def get_actor(actor_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Actor).where(Actor.id == actor_id))
    actor = result.scalar_one_or_none()
    if not actor:
        raise HTTPException(status_code=404, detail="Actor not found")
    return actor
