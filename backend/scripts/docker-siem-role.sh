#!/bin/sh
# First-start hook for the postgres container: create the read-only role used by the SIEM app.
# Tables do not exist yet. Default privileges make them readable when the backend creates them,
# and the backend then withdraws access to the token and key columns (app/db/grants.py).
set -e
psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v siem_password="$SIEM_DB_PASSWORD" <<'SQL'
CREATE ROLE lookout_siem LOGIN PASSWORD :'siem_password';
ALTER ROLE lookout_siem SET default_transaction_read_only = on;
GRANT CONNECT ON DATABASE lookout TO lookout_siem;
GRANT USAGE ON SCHEMA public TO lookout_siem;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO lookout_siem;
SQL
