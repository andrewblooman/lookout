import asyncio
from contextlib import asynccontextmanager
import logging

from fastapi import FastAPI
from sqlalchemy import text
from fastapi.middleware.cors import CORSMiddleware

from app.core.config import settings
from app.db.session import engine
from app.db.base import Base
from app.db.graph_index import install as install_graph_index
from app.db.grants import install as install_grants
from app.db.search_index import install as install_search_index
from app.api.v1.router import router as v1_router

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Create all tables on startup (Alembic handles migrations in prod)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        await conn.run_sync(install_graph_index)
        # create_all adds tables, not columns, to an existing schema.
        for statement in (
            "ALTER TABLE ioc_reviews ADD COLUMN IF NOT EXISTS reviewer varchar",
            "ALTER TABLE ioc_sources ADD COLUMN IF NOT EXISTS threat_type varchar",
            "ALTER TABLE ioc_sources ADD COLUMN IF NOT EXISTS families varchar[] NOT NULL DEFAULT '{}'",
            "ALTER TABLE ioc_sources ADD COLUMN IF NOT EXISTS actors varchar[] NOT NULL DEFAULT '{}'",
            "ALTER TABLE ioc_sources ADD COLUMN IF NOT EXISTS campaigns varchar[] NOT NULL DEFAULT '{}'",
            "ALTER TABLE feeds ADD COLUMN IF NOT EXISTS last_run_stats jsonb",
        ):
            await conn.execute(text(statement))
        await conn.run_sync(install_search_index)
        await conn.run_sync(install_grants)

    # Add default feeds and start scheduler after tables exist
    from app.services.ingest.default_feeds import ensure_default_feeds
    from app.core.scheduler import start_scheduler, run_all_feeds

    await ensure_default_feeds()
    start_scheduler()
    asyncio.create_task(run_all_feeds())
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
