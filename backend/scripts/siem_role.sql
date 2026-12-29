-- Read-only database role for the SIEM app and the MCP server.
--
-- Run once as the role that owns Lookout's tables (the DATABASE_URL user), which needs CREATEROLE:
--   psql "postgresql://lookout:...@localhost:5432/lookout" -v siem_password='a-long-random-secret' -f scripts/siem_role.sql
-- Then set SIEM_DATABASE_URL=postgresql+asyncpg://lookout_siem:<password>@<host>:5432/lookout
--
-- The role can read indicators, CVEs and feed status. It cannot read feed API tokens or API key hashes,
-- and it cannot write anything.

SELECT 'CREATE ROLE lookout_siem LOGIN'
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'lookout_siem') \gexec

ALTER ROLE lookout_siem WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD :'siem_password';
ALTER ROLE lookout_siem SET default_transaction_read_only = on;

SELECT format('GRANT CONNECT ON DATABASE %I TO lookout_siem', current_database()) \gexec
GRANT USAGE ON SCHEMA public TO lookout_siem;
SELECT lookout_grant_readonly('lookout_siem');
-- Tables created later by this owner are readable too. lookout_grant_readonly runs again after
-- every migration and withdraws access to secret columns.
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO lookout_siem;
