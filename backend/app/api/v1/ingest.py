import asyncio
from fastapi import APIRouter, Depends

from app.core.auth import require

router = APIRouter(prefix="/ingest", tags=["ingest"])


@router.post("/trigger", status_code=202, dependencies=[Depends(require("admin"))])
async def trigger_all():
    from app.core.scheduler import run_all_feeds
    asyncio.create_task(run_all_feeds(force=True))
    return {"status": "triggered"}
