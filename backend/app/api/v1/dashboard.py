from typing import Literal
from app.services.geography import heatmap
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func

from app.db.session import get_db
from app.models import Actor, Campaign, IOC, CVE, NewsArticle
from app.services.cache import cache_get, cache_set
from app.services.trending import compute_trending
from app.schemas.trending import TrendingAttack

router = APIRouter(prefix="/dashboard", tags=["dashboard"])


@router.get("/summary")
async def get_summary(db: AsyncSession = Depends(get_db)):
    cached = await cache_get("dashboard:summary")
    if cached:
        return cached

    actor_count = await db.scalar(select(func.count()).select_from(Actor))
    campaign_count = await db.scalar(select(func.count()).select_from(Campaign).where(Campaign.status == "active"))
    ioc_count = await db.scalar(select(func.count()).select_from(IOC))
    cve_count = await db.scalar(select(func.count()).select_from(CVE).where(CVE.kev_status == True))  # noqa: E712
    critical_cves = await db.scalar(
        select(func.count()).select_from(CVE).where(CVE.severity == "critical", CVE.kev_status == True)  # noqa: E712
    )

    result = {
        "threat_level": "high",
        "actor_count": actor_count or 0,
        "active_campaign_count": campaign_count or 0,
        "ioc_count": ioc_count or 0,
        "kev_cve_count": cve_count or 0,
        "critical_kev_count": critical_cves or 0,
    }
    await cache_set("dashboard:summary", result, ttl=120)
    return result


@router.get("/heatmap")
async def get_heatmap(
    layer: Literal["actors", "targets", "active", "infrastructure"] = "actors",
    days: Literal["0", "1", "7", "30"] = "0",
    db: AsyncSession = Depends(get_db),
):
    return await heatmap(db, layer, int(days))


@router.get("/trending", response_model=list[TrendingAttack])
async def get_trending(db: AsyncSession = Depends(get_db)):
    cached = await cache_get("trending:list")
    if cached:
        return cached

    trends = await compute_trending(db, days=30, limit=5)
    # Trim articles to 3 per trend for the preview list
    preview = [
        {**t.model_dump(mode="json"), "articles": t.model_dump(mode="json")["articles"][:3]}
        for t in trends
    ]
    await cache_set("trending:list", preview, ttl=3600)
    return preview


@router.get("/trending/{trend_id}", response_model=TrendingAttack)
async def get_trend_detail(trend_id: str, db: AsyncSession = Depends(get_db)):
    cached = await cache_get("trending:full")
    if cached:
        for trend in cached:
            if trend["id"] == trend_id:
                return trend
        raise HTTPException(status_code=404, detail="Trend not found")

    trends = await compute_trending(db, days=30, limit=5)
    full = [t.model_dump(mode="json") for t in trends]
    await cache_set("trending:full", full, ttl=3600)
    for trend in trends:
        if trend.id == trend_id:
            return trend
    raise HTTPException(status_code=404, detail="Trend not found")
