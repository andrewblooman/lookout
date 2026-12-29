"""Alembic migrations are the only way the schema changes. Run on startup by the API and the ingest CLI.

Databases built by the old ``create_all`` startup have tables but no Alembic version. They are
brought up to the current models once, checked against them, and stamped at head. A database
that still differs is refused rather than guessed at.
"""
import logging
from pathlib import Path

from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from sqlalchemy import inspect, text

import app.models  # noqa: F401 (registers every model with the metadata)
from app.db.base import Base
from app.db.grants import install as install_grants
from app.db.graph_index import install as install_graph_index
from app.db.search_index import install as install_search_index

logger = logging.getLogger(__name__)
BACKEND = Path(__file__).resolve().parents[2]
_LOCK = 74132026  # pg_advisory_xact_lock key: one migrator at a time

# Columns added after the create_all era. ADD COLUMN IF NOT EXISTS brings an old database level.
_LEGACY_COLUMNS = [
    "ALTER TABLE campaigns ADD COLUMN IF NOT EXISTS affected_organizations varchar[] NOT NULL DEFAULT '{}'",
    "ALTER TABLE ioc_reviews ADD COLUMN IF NOT EXISTS reviewer varchar",
    "ALTER TABLE ioc_sources ADD COLUMN IF NOT EXISTS threat_type varchar",
    "ALTER TABLE ioc_sources ADD COLUMN IF NOT EXISTS families varchar[] NOT NULL DEFAULT '{}'",
    "ALTER TABLE ioc_sources ADD COLUMN IF NOT EXISTS actors varchar[] NOT NULL DEFAULT '{}'",
    "ALTER TABLE ioc_sources ADD COLUMN IF NOT EXISTS campaigns varchar[] NOT NULL DEFAULT '{}'",
    "ALTER TABLE feeds ADD COLUMN IF NOT EXISTS last_run_stats jsonb",
    "ALTER TABLE feeds ADD COLUMN IF NOT EXISTS last_attempt_at timestamptz",
    "ALTER TABLE iocs ADD COLUMN IF NOT EXISTS network cidr",
    "CREATE INDEX IF NOT EXISTS ix_iocs_network ON iocs USING gist (network inet_ops)",
    "ALTER TABLE iocs ADD COLUMN IF NOT EXISTS last_listed_at timestamptz",
]


class SchemaMismatch(RuntimeError):
    pass


def alembic_config(connection=None) -> Config:
    cfg = Config(str(BACKEND / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND / "alembic"))
    if connection is not None:
        cfg.attributes["connection"] = connection
    return cfg


def include_object(obj, name, type_, reflected, compare_to):
    """Objects created with raw SQL (graph projection, trigram index) are not ORM models."""
    return not (reflected and compare_to is None)


def differences(connection) -> list:
    context = MigrationContext.configure(connection, opts={"include_object": include_object})
    return compare_metadata(context, Base.metadata)


def _adopt(connection, cfg) -> None:
    logger.warning("Database has no Alembic version: adopting a create_all schema")
    Base.metadata.create_all(connection)
    for statement in _LEGACY_COLUMNS:
        connection.execute(text(statement))
    if "graph_names" not in inspect(connection).get_table_names():
        install_graph_index(connection)
    install_search_index(connection)
    diff = differences(connection)
    if diff:
        raise SchemaMismatch("The database schema differs from the models and has no Alembic version, "
                             f"so it was not changed further. Differences: {diff}")
    command.stamp(cfg, "head")


def ensure_schema(connection) -> None:
    """Bring the database to the latest migration. Call inside a transaction."""
    connection.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": _LOCK})
    cfg = alembic_config(connection)
    tables = set(inspect(connection).get_table_names())
    if "alembic_version" not in tables and "iocs" in tables:
        _adopt(connection, cfg)
    command.upgrade(cfg, "head")
    install_grants(connection)
