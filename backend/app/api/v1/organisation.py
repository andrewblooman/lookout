from typing import Annotated

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field, StringConstraints
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import require
from app.db.session import get_db
from app.models.cve import Organisation, OrganisationDetails

router = APIRouter(prefix="/organisation", tags=["organisation"])


class Profile(BaseModel):
    sector: str = Field(default="", max_length=120)
    platform: str = Field(default="", max_length=200)
    stack: list[Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200)]] = Field(default_factory=list, max_length=50)
    priorities: list[Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200)]] = Field(default_factory=list, max_length=30)
    technologies: list[Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=256)]] = Field(max_length=500)


@router.get("")
async def profile(db: AsyncSession = Depends(get_db)) -> Profile:
    org = await db.get(Organisation, 1)
    context = await db.get(OrganisationDetails, 1)
    return Profile(technologies=org.technologies if org else [], **(context.details if context else {}))


@router.put("", dependencies=[Depends(require("admin"))])
async def save_profile(data: Profile, db: AsyncSession = Depends(get_db)) -> Profile:
    names = sorted({name.casefold() for name in data.technologies})
    stmt = insert(Organisation).values(id=1, technologies=names)
    await db.execute(stmt.on_conflict_do_update(index_elements=["id"], set_={"technologies": names}))
    current = await db.get(OrganisationDetails, 1)
    updates = data.model_dump(exclude={"technologies"}, exclude_unset=True)
    details = {**(current.details if current else {}), **updates}
    stmt = insert(OrganisationDetails).values(id=1, details=details)
    await db.execute(stmt.on_conflict_do_update(index_elements=["id"], set_={"details": details}))
    await db.commit()
    return Profile(technologies=names, **details)


@router.get("/activity")
async def activity(db: AsyncSession = Depends(get_db)):
    from datetime import datetime, timedelta, timezone
    from sqlalchemy import select
    from app.models import NewsArticle
    from app.services.relevance import matched, mentions

    org = await profile(db)
    today = datetime.now(timezone.utc).date()
    start = today - timedelta(days=29)
    days = {start + timedelta(days=i): {"total": 0, "matched": 0} for i in range(30)}
    topics = {line.split("|")[0].strip(): 0 for line in org.priorities}
    rows = await db.execute(select(NewsArticle.published_at, NewsArticle.title, NewsArticle.summary)
                            .where(NewsArticle.published_at >= datetime.combine(start, datetime.min.time(), timezone.utc)))
    for published, title, summary in rows:
        day = days.get(published.astimezone(timezone.utc).date())
        if day is None:
            continue
        day["total"] += 1
        text = f"{title} {summary or ''}"
        labels = {label for label, _ in matched(org.priorities, text)}
        if labels or mentions(org.stack, text):
            day["matched"] += 1
        for label in labels & topics.keys():
            topics[label] += 1
    return {"days": [dict(date=d, **v) for d, v in days.items()], "topics": topics}
