import uuid
from fastapi import APIRouter, Depends, Query, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, or_, case
from app.api.v1.organisation import profile
from app.services.relevance import mentions, sql_mentions

from app.db.session import get_db
from app.models import NewsArticle
from app.schemas.news import NewsArticleOut, NewsArticleList

router = APIRouter(prefix="/news", tags=["news"])


def present(article, org):
    item = NewsArticleOut.model_validate(article)
    text = f"{item.title} {item.summary or ''}"
    item.matches = mentions(org.stack, text)
    item.topics = mentions(org.priorities, text)
    if item.matches or item.topics:
        item.priority = 60 * bool(item.matches) + 40 * bool(item.topics)
    return item


@router.get("", response_model=NewsArticleList)
async def list_news(
    skip: int = Query(0, ge=0),
    limit: int = Query(20, ge=1, le=100),
    relevant: bool = False,
    latest: bool = False,
    source: str | None = None,
    q: str | None = None,
    db: AsyncSession = Depends(get_db),
):
    org = await profile(db)
    query = select(NewsArticle)
    if relevant:
        text = func.concat_ws(" ", NewsArticle.title, NewsArticle.summary)
        product = sql_mentions(org.stack, text)
        topic = sql_mentions(org.priorities, text)
        query = query.where(or_(product, topic))
    if source:
        query = query.where(NewsArticle.source_name.ilike(f"%{source}%"))
    if q:
        query = query.where(
            or_(NewsArticle.title.ilike(f"%{q}%"), NewsArticle.summary.ilike(f"%{q}%"))
        )

    total = await db.scalar(select(func.count()).select_from(query.subquery()))
    if relevant and not latest:
        query = query.order_by((case((product, 60), else_=0) + case((topic, 40), else_=0)).desc())
    result = await db.execute(query.offset(skip).limit(limit).order_by(NewsArticle.published_at.desc().nullslast(), NewsArticle.id))
    return NewsArticleList(total=total or 0, items=[present(item, org) for item in result.scalars()])


@router.get("/{article_id}", response_model=NewsArticleOut)
async def get_article(article_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(NewsArticle).where(NewsArticle.id == article_id))
    article = result.scalar_one_or_none()
    if not article:
        raise HTTPException(status_code=404, detail="Article not found")
    return present(article, await profile(db))
