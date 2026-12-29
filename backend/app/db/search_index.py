"""Trigram index so substring search on indicator values does not scan the table."""
from sqlalchemy import text

INDEX = "CREATE INDEX {concurrently} IF NOT EXISTS ix_iocs_value_trgm ON iocs USING gin (value gin_trgm_ops)"


def install(connection, concurrently: bool = False) -> None:
    connection.execute(text("CREATE EXTENSION IF NOT EXISTS pg_trgm"))
    connection.execute(text(INDEX.format(concurrently="CONCURRENTLY" if concurrently else "")))
