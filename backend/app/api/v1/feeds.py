import uuid
import httpx
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func

from app.core.auth import require
from app.db.session import get_db
from app.models import Feed
from app.schemas.feed import FeedCreate, FeedUpdate, FeedOut, FeedList, FeedTypeOut
from app.services.ingest.registry import FEED_TYPES, check_pinned, licence_of
from app.services.net import UnsafeURL, check_url
from app.services.token import TokenKeyMissing, encrypt_token

router = APIRouter(prefix="/feeds", tags=["feeds"])
admin = [Depends(require("admin"))]


async def _validate(feed_type: str, url: str, has_token: bool, interval: int | None = None,
                    enabling: bool = True) -> None:
    kind = FEED_TYPES.get(feed_type)
    if kind is None:
        raise HTTPException(status_code=422, detail=f"No connector exists for feed type {feed_type}; delete the feed")
    if enabling and kind.licence.status == "denied":
        raise HTTPException(status_code=422, detail=f"The licence registry denies {kind.label}: {kind.licence.note}")
    if interval is not None and interval < kind.min_interval_hours:
        raise HTTPException(status_code=422,
                            detail=f"{kind.label} may be fetched at most every {kind.min_interval_hours} hours")
    try:
        check_pinned(feed_type, url, has_token=has_token)
        await check_url(url)
    except UnsafeURL as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


def _encrypt(token: str) -> str:
    try:
        return encrypt_token(token)
    except TokenKeyMissing as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


def _to_feed_out(feed: Feed) -> FeedOut:
    return FeedOut(
        id=feed.id,
        name=feed.name,
        feed_type=feed.feed_type,
        url=feed.url,
        has_token=feed.api_token_encrypted is not None,
        enabled=feed.enabled,
        poll_interval_hours=feed.poll_interval_hours,
        last_ingested_at=feed.last_ingested_at,
        last_error=feed.last_error,
        last_run_stats=feed.last_run_stats,
        licence=licence_of(feed.feed_type),
        created_at=feed.created_at,
    )


@router.get("", response_model=FeedList)
async def list_feeds(db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Feed).order_by(Feed.created_at))
    feeds = result.scalars().all()
    total = await db.scalar(select(func.count()).select_from(Feed))
    return FeedList(total=total or 0, items=[_to_feed_out(f) for f in feeds])


@router.get("/types", response_model=list[FeedTypeOut])
async def feed_types():
    return [FeedTypeOut(feed_type=name, label=kind.label, token=kind.token, urls=list(kind.urls), hosts=list(kind.hosts),
                        licence=kind.licence.status, licence_note=kind.licence.note, licence_terms=kind.licence.terms,
                        licence_checked=kind.licence.checked, min_interval_hours=kind.min_interval_hours)
            for name, kind in FEED_TYPES.items()]


@router.get("/{feed_id}", response_model=FeedOut)
async def get_feed(feed_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Feed).where(Feed.id == feed_id))
    feed = result.scalar_one_or_none()
    if not feed:
        raise HTTPException(status_code=404, detail="Feed not found")
    return _to_feed_out(feed)


@router.post("", response_model=FeedOut, status_code=201, dependencies=admin)
async def create_feed(data: FeedCreate, db: AsyncSession = Depends(get_db)):
    await _validate(data.feed_type, data.url, bool(data.api_token), data.poll_interval_hours)
    existing = await db.scalar(
        select(Feed).where(Feed.feed_type == data.feed_type, Feed.url == data.url)
    )
    if existing is not None:
        raise HTTPException(
            status_code=409,
            detail=f"A feed of type '{data.feed_type}' with this URL already exists ('{existing.name}')",
        )
    feed = Feed(
        name=data.name,
        feed_type=data.feed_type,
        url=data.url,
        api_token_encrypted=_encrypt(data.api_token) if data.api_token else None,
        enabled=data.enabled,
        poll_interval_hours=data.poll_interval_hours,
    )
    db.add(feed)
    await db.commit()
    await db.refresh(feed)
    return _to_feed_out(feed)


@router.put("/{feed_id}", response_model=FeedOut, dependencies=admin)
async def update_feed(feed_id: uuid.UUID, data: FeedUpdate, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Feed).where(Feed.id == feed_id))
    feed = result.scalar_one_or_none()
    if not feed:
        raise HTTPException(status_code=404, detail="Feed not found")

    if data.url is not None and data.url != feed.url:
        conflict = await db.scalar(
            select(Feed).where(
                Feed.feed_type == feed.feed_type,
                Feed.url == data.url,
                Feed.id != feed_id,
            )
        )
        if conflict is not None:
            raise HTTPException(
                status_code=409,
                detail=f"A feed of type '{feed.feed_type}' with this URL already exists ('{conflict.name}')",
            )

    url = data.url if data.url is not None else feed.url
    host_changed = httpx.URL(url).host != httpx.URL(feed.url).host
    # A stored token stays with the host it was entered for.
    keeps_token = bool(data.api_token) or (data.api_token is None and feed.api_token_encrypted and not host_changed)
    # A denied feed can still be renamed or switched off. It cannot be switched on.
    await _validate(feed.feed_type, url, bool(keeps_token), data.poll_interval_hours, enabling=data.enabled is True)

    if data.name is not None:
        feed.name = data.name
    if data.api_token is not None:
        feed.api_token_encrypted = _encrypt(data.api_token) if data.api_token else None
    elif host_changed:
        feed.api_token_encrypted = None
    feed.url = url
    if data.enabled is not None:
        feed.enabled = data.enabled
    if data.poll_interval_hours is not None:
        feed.poll_interval_hours = data.poll_interval_hours

    await db.commit()
    await db.refresh(feed)
    return _to_feed_out(feed)


@router.delete("/{feed_id}", status_code=204, dependencies=admin)
async def delete_feed(feed_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Feed).where(Feed.id == feed_id))
    feed = result.scalar_one_or_none()
    if not feed:
        raise HTTPException(status_code=404, detail="Feed not found")
    await db.delete(feed)
    await db.commit()


@router.post("/{feed_id}/trigger", status_code=202, dependencies=admin)
async def trigger_feed(feed_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Feed).where(Feed.id == feed_id))
    feed = result.scalar_one_or_none()
    if not feed:
        raise HTTPException(status_code=404, detail="Feed not found")

    import asyncio
    from app.core.scheduler import run_feed

    asyncio.create_task(run_feed(feed))
    return {"status": "triggered", "feed_id": str(feed_id)}
