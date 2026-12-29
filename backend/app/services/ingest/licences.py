"""Apply the licence registry to stored data: purge everything that came from denied feeds."""
import logging

from sqlalchemy import delete, func, select, update

from app.models import IOC
from app.models.ioc import IOCSource
from app.services.ingest.registry import FEED_TYPES
from app.services.lifecycle import provider

logger = logging.getLogger(__name__)


def denied_sources() -> set[str]:
    return {s for kind in FEED_TYPES.values() if kind.licence.status == "denied" for s in kind.sources}


async def purge_denied(db) -> dict:
    """Delete indicators and other records from denied feeds. Call inside a transaction."""
    raw = denied_sources()
    providers = {provider(s) for s in raw}
    result = {}
    removed = await db.execute(delete(IOCSource).where(IOCSource.provider.in_(providers)))
    result["provider_records"] = removed.rowcount
    remaining = select(IOCSource.ioc_id).where(IOCSource.ioc_id == IOC.id).exists()
    gone = await db.execute(delete(IOC).where(~remaining, IOC.source.in_(raw | providers)))
    result["indicators"] = gone.rowcount
    # Indicators other providers also list stay, credited to the earliest remaining provider.
    earliest = (select(IOCSource.provider).where(IOCSource.ioc_id == IOC.id)
                .order_by(IOCSource.first_recorded).limit(1).scalar_subquery())
    score = (select(IOCSource.confidence).where(IOCSource.ioc_id == IOC.id)
             .order_by(IOCSource.first_recorded).limit(1).scalar_subquery())
    listed = select(func.max(IOCSource.last_recorded)).where(IOCSource.ioc_id == IOC.id).scalar_subquery()
    moved = await db.execute(update(IOC).where(IOC.source.in_(raw | providers))
                             .values(source=earliest, confidence=score, tags=[], last_listed_at=listed))
    result["reattributed"] = moved.rowcount
    for name, kind in FEED_TYPES.items():
        if kind.licence.status == "denied" and kind.purge:
            result[name] = await kind.purge(db)
    if any(v for v in result.values() if isinstance(v, int)) or any(isinstance(v, dict) for v in result.values()):
        logger.info("Purged data from feeds whose licence is denied: %s", result)
    return result


async def enforce() -> dict:
    from app.db.session import AsyncSessionLocal
    async with AsyncSessionLocal() as db:
        result = await purge_denied(db)
        await db.commit()
    return result
