"""Trigram index so substring search on indicator values does not scan the table."""
from sqlalchemy import text


def install(connection) -> None:
    connection.execute(text("CREATE EXTENSION IF NOT EXISTS pg_trgm"))
    connection.execute(text("CREATE INDEX IF NOT EXISTS ix_iocs_value_trgm ON iocs USING gin (value gin_trgm_ops)"))
