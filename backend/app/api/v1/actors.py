import re
import uuid
from fastapi import APIRouter, Depends, Query, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import cast, func, or_, select, String
from sqlalchemy.dialects.postgresql import JSONB

from app.db.session import get_db
from app.models import Actor, Campaign, EntityEvidence, IOC, Malware
from app.schemas.actor import ActorArticle, ActorOut, ActorList, TopActor, TopActors
from app.services.news_actors import recent_mentions

router = APIRouter(prefix="/actors", tags=["actors"])

_links = func.coalesce(EntityEvidence.details["links"], func.jsonb_build_array())
_linked_ids = select(func.jsonb_array_elements(_links, type_=JSONB)["id"].astext)
_letter = func.upper(func.left(Actor.name, 1))
# A name with only a reference is a bibliography entry, not an actor profile.
substantive = or_(
    func.length(func.coalesce(Actor.description, "")) >= 40,
    cast(Actor.id, String).in_(_linked_ids.where(EntityEvidence.kind == "campaign")),
    Actor.id.in_(select(EntityEvidence.entity_id).where(
        EntityEvidence.kind == "actor", func.jsonb_array_length(_links) > 0)),
    *(Actor.id.in_(select(model.actor_id).where(model.actor_id.is_not(None))) for model in (Campaign, Malware, IOC)),
)


_APT = re.compile(r"APT[ -]?(\d+)", re.I)


async def numbered_apts(db):
    """One actor per APT number, found by name or alias."""
    names = func.concat_ws(" ", Actor.name, func.array_to_string(Actor.aliases, " "))
    rows = await db.execute(
        select(Actor, EntityEvidence.details["crowdstrike"]["terms"])
        .outerjoin(EntityEvidence, EntityEvidence.entity_id == Actor.id)
        .where(names.op("~*")(r"\mAPT[ -]?\d+")).order_by(Actor.id))
    found = {}
    for actor, terms in rows:
        for name in [actor.name, *(actor.aliases or [])]:
            if not (match := _APT.fullmatch(name)):
                continue
            # Several records can claim a number. Prefer ATT&CK's, then a direct name, then CrowdStrike's match.
            rank = (actor.source == "mitre_attack", name == actor.name,
                    any(_APT.fullmatch(t) and _APT.fullmatch(t)[1] == match[1] for t in terms or []))
            number = int(match[1])
            if number not in found or rank > found[number][0]:
                found[number] = (rank, actor)
    # An actor listed under several numbers keeps the lowest.
    return {actor: number for number, (_, actor) in sorted(found.items(), reverse=True)}


@router.get("/top", response_model=TopActors)
async def top_actors(days: int = Query(30, ge=1, le=365), db: AsyncSession = Depends(get_db)):
    """Actors named in recent news, numbered APTs, and CrowdStrike's published adversaries."""
    mentions = await recent_mentions(db, days)
    name = EntityEvidence.details["crowdstrike"]["name"].astext
    tracked = {actor: label for actor, label in await db.execute(
        select(Actor, name).join(EntityEvidence, EntityEvidence.entity_id == Actor.id).where(name.is_not(None)))}
    apts = await numbered_apts(db)
    items = []
    for actor in mentions.keys() | tracked.keys() | apts.keys():
        articles = mentions.get(actor, [])
        items.append(TopActor.model_validate(actor).model_copy(update=dict(
            mentions=len(articles),
            article=ActorArticle.model_validate(articles[0], from_attributes=True) if articles else None,
            crowdstrike_name=tracked.get(actor),
            apt_number=apts.get(actor),
        )))
    items.sort(key=lambda a: (-a.mentions, -a.article.published_at.timestamp() if a.article else 0, a.name.casefold()))
    return TopActors(days=days, items=items)


@router.get("", response_model=ActorList)
async def list_actors(
    skip: int = Query(0, ge=0),
    limit: int = Query(20, ge=1, le=100),
    country: str | None = None,
    motivation: str | None = None,
    q: str | None = None,
    letter: str | None = Query(None, pattern="^([A-Za-z]|#)$"),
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

    initials = (query if include_sparse else query.where(substantive)).with_only_columns(
        _letter, func.count(), maintain_column_froms=True).group_by(_letter)
    letters = {}
    for initial, count in await db.execute(initials):
        key = initial if "A" <= initial <= "Z" else "#"
        letters[key] = letters.get(key, 0) + count
    if letter:
        query = query.where(_letter.op("!~")("^[A-Z]") if letter == "#" else _letter == letter.upper())

    matching = await db.scalar(select(func.count()).select_from(query.subquery())) or 0
    shown = query.where(substantive)
    detailed = await db.scalar(select(func.count()).select_from(shown.subquery())) or 0
    if not include_sparse:
        query = shown
    result = await db.execute(query.offset(skip).limit(limit).order_by(func.lower(Actor.name), Actor.id))
    return ActorList(total=matching if include_sparse else detailed, sparse=matching - detailed,
                     letters=letters, items=result.scalars().all())


@router.get("/{actor_id}", response_model=ActorOut)
async def get_actor(actor_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Actor).where(Actor.id == actor_id))
    actor = result.scalar_one_or_none()
    if not actor:
        raise HTTPException(status_code=404, detail="Actor not found")
    return actor
