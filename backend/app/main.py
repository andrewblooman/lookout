import asyncio
from contextlib import asynccontextmanager
import logging

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.core.config import settings
from app.db.session import engine
from app.db.migrate import ensure_schema
from app.api.v1.router import router as v1_router

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Migrations are the only way the schema changes.
    async with engine.begin() as conn:
        await conn.run_sync(ensure_schema)

    # Add default feeds and start scheduler after tables exist
    from app.services.ingest.default_feeds import ensure_default_feeds
    from app.core.scheduler import start_scheduler, run_all_feeds

    await ensure_default_feeds()
    from app.services.ingest.licences import enforce
    await enforce()
    if settings.run_scheduler:
        start_scheduler()
        asyncio.create_task(run_all_feeds())
    else:
        logger.info("RUN_SCHEDULER is off: feeds are collected by `python -m app.ingest`")
    logger.info("Lookout backend started")
    yield
    from app.core.scheduler import shutdown_scheduler
    shutdown_scheduler()


app = FastAPI(title="Lookout Threat Intelligence API", version="1.0.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(v1_router, prefix="/api/v1")


@app.get("/health")
async def health():
    return {"status": "ok"}
