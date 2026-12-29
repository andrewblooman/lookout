"""Read access for the SIEM role: everything except feed tokens and API key hashes."""
from sqlalchemy import text

GRANT_FUNCTION = """
CREATE OR REPLACE FUNCTION lookout_grant_readonly(target name) RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    feed_columns text;
BEGIN
    EXECUTE format('GRANT SELECT ON ALL TABLES IN SCHEMA public TO %I', target);
    EXECUTE format('REVOKE ALL ON api_keys, feeds FROM %I', target);
    SELECT string_agg(quote_ident(column_name), ', ') INTO feed_columns
    FROM information_schema.columns
    WHERE table_schema = 'public' AND table_name = 'feeds' AND column_name <> 'api_token_encrypted';
    EXECUTE format('GRANT SELECT (%s) ON feeds TO %I', feed_columns, target);
END $$;
"""

REGRANT = """
DO $$ BEGIN
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'lookout_siem') THEN
        PERFORM lookout_grant_readonly('lookout_siem');
    END IF;
END $$;
"""


def install(connection) -> None:
    connection.execute(text(GRANT_FUNCTION))
    connection.execute(text(REGRANT))
