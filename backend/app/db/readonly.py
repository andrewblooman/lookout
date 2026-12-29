"""Connection for the read-only consumers (SIEM app, MCP server).

In production SIEM_DATABASE_URL logs in as a role with SELECT only (see scripts/siem_role.sql).
Every transaction on this engine is also read-only on the server side.
"""
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.config import settings

engine = create_async_engine(settings.siem_database_url or settings.database_url, echo=False, pool_pre_ping=True,
                             connect_args={"server_settings": {"default_transaction_read_only": "on"}})
ReadOnlySession = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)


async def get_readonly_db():
    async with ReadOnlySession() as session:
        yield session
