from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.session import get_db
from app.services import lookup as service

router = APIRouter(prefix="/lookup", tags=["lookup"])


@router.get("")
async def lookup(q: list[str] = Query(..., max_length=service.MAX_VALUES), include_expired: bool = False,
                 db: AsyncSession = Depends(get_db)):
    """The same lookup the SIEM API and the MCP tool use. Repeat q for each value."""
    values = [v for v in q if v.strip()]
    if not values:
        raise HTTPException(422, "Give at least one value")
    return await service.lookup(db, values, include_expired)


@router.get("/health")
async def health(db: AsyncSession = Depends(get_db)):
    return await service.store_health(db)
