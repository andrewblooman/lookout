"""Version 1 graph projection. Shared by Alembic 0006 and create_all installs.

Each source row owns its entries, including shared facet labels. Alias keys are
resolved at read time so later imports and ambiguous names need no reindex.
"""

from sqlalchemy import text

TABLES = {
    "actors": ("actor", "name"),
    "malware": ("malware", "name"),
    "campaigns": ("campaign", "name"),
    "reports": ("report", "title"),
    "news": ("article", "title"),
    "iocs": ("ioc", "value"),
    "cves": ("cve", "cve_id"),
}
KEYS = {
    **dict.fromkeys(TABLES, "id"),
    "relationships": "id",
    "entity_evidence": "entity_id",
    "cve_context": "cve_id",
}

DDL = [
    'CREATE EXTENSION IF NOT EXISTS "uuid-ossp"',
    "CREATE EXTENSION IF NOT EXISTS pg_trgm",
    """CREATE FUNCTION graph_key(kind text, label text) RETURNS uuid
       LANGUAGE sql IMMUTABLE STRICT AS $$
       SELECT uuid_generate_v5(uuid_ns_url(), 'lookout/' || kind || '/' || casefold(label))
       $$""",
    """CREATE TABLE graph_names (
        origin text, owner text, id uuid, kind text, label text, lookup uuid)""",
    """CREATE TABLE graph_edges (
        origin text, owner text, src uuid, dst uuid, relation text,
        evidence text, stamp timestamptz, confidence integer, seq bigint GENERATED ALWAYS AS IDENTITY)""",
]
INDEXES = [
    "CREATE INDEX ON graph_names(origin, owner)",
    "CREATE INDEX ON graph_names(id, lookup)",
    "CREATE INDEX ON graph_names(lookup, id)",
    "CREATE INDEX ON graph_names USING gin(casefold(label) gin_trgm_ops)",
    "CREATE INDEX ON graph_edges(origin, owner)",
    "CREATE INDEX ON graph_edges(src, stamp DESC NULLS LAST, seq DESC)",
    "CREATE INDEX ON graph_edges(dst, stamp DESC NULLS LAST, seq DESC)",
    "CREATE INDEX ON graph_edges(relation, stamp DESC NULLS LAST, seq DESC)",
    "CREATE INDEX ON graph_edges(src, dst, relation)",
]

SEEN = "coalesce(last_seen,first_seen,created_at)"
CAMPAIGN = "coalesce(end_date,start_date,created_at)"
PUBLISHED = "coalesce(published_at,created_at)"


def projections(table):
    # Each fragment runs against either the full table during backfill or NEW.
    if table in TABLES:
        kind, label = TABLES[table]
        yield "names", f"id, '{kind}', {label}, id"
        if kind in ("actor", "malware", "cve"):
            terms = "ARRAY[cve_id]" if kind == "cve" else "array_prepend(name,aliases)"
            yield (
                "names",
                f"""id, '{kind}', term, graph_key('{kind}',term)
                FROM unnest({terms}) term WHERE term IS NOT NULL""",
            )
    if table in ("malware", "iocs"):
        fallback = "Malware record" if table == "malware" else "Indicator record"
        for col, rel in [("actor_id", "attributed_to"), ("campaign_id", "used_in")]:
            yield (
                "edges",
                f"""id,{col},'{rel}',coalesce(source,'{fallback}'),{SEEN},NULL::integer
                WHERE {col} IS NOT NULL""",
            )
    if table == "campaigns":
        yield (
            "edges",
            f"""id,actor_id,'attributed_to',coalesce(source,'Campaign record'),
            {CAMPAIGN},NULL::integer WHERE actor_id IS NOT NULL""",
        )
    if table in ("campaigns", "cve_context"):
        facets = [("region", "target_regions"), ("sector", "target_sectors")]
        if table == "cve_context":
            facets = [("package", "packages")]
        for kind, array in facets:
            key = f"graph_key('{kind}',term)"
            yield "names", f"{key},'{kind}',term,{key} FROM unnest({array}) term"
            if kind == "package":
                yield (
                    "edges",
                    f"""(SELECT id FROM cves WHERE cves.cve_id=r.cve_id),
                    {key},'affects_package','OSV · check versions',osv_checked,NULL::integer
                    FROM unnest(packages) term""",
                )
            else:
                yield (
                    "edges",
                    f"""id,{key},'targets',coalesce(source,'Campaign record'),
                    {CAMPAIGN},NULL::integer FROM unnest({array}) term""",
                )
    if table == "news":
        for kind in ("actor", "malware", "cve"):
            yield (
                "edges",
                f"""id,graph_key('{kind}',term),'mentions',url,{PUBLISHED},NULL::integer
                FROM unnest(extracted_{kind}{"s" if kind != "malware" else ""}) term""",
            )
    if table == "reports":
        yield (
            "edges",
            f"""id,term::uuid,'references',title,{PUBLISHED},NULL::integer
            FROM unnest(actor_ids || campaign_ids || ioc_ids || cve_ids) term
            WHERE pg_input_is_valid(term,'uuid')""",
        )
    if table == "relationships":
        yield (
            "edges",
            "source_id,target_id,relationship_type,'Relationship ' || id,created_at,confidence",
        )
    if table == "entity_evidence":
        yield (
            "edges",
            """entity_id,(item->>'id')::uuid,
            CASE WHEN item->>'kind'='actor' THEN 'attributed_to' ELSE 'uses' END,
            CASE WHEN item->>'source'='malpedia' THEN coalesce(item->>'url','Malpedia')
                 WHEN kind='actor' THEN 'https://attack.mitre.org/groups/' || external_id || '/'
                 ELSE coalesce(details#>>'{references,0,url}','Campaign record') END,
            CASE WHEN pg_input_is_valid(item->>'date','timestamptz')
                 THEN (item->>'date')::timestamptz END,NULL::integer
            FROM jsonb_array_elements(details->'links') item
            WHERE kind IN ('actor','campaign') AND pg_input_is_valid(item->>'id','uuid')""",
        )


def inserts(table, key):
    for target, fragment in projections(table):
        # LATERAL lets the same projection handle arrays and scalar fields.
        yield target, f"""INSERT INTO graph_{target}
            SELECT '{table}',r.{key}::text,p.* FROM {table} r
            CROSS JOIN LATERAL (SELECT {fragment}) p"""


def sync_function(table, key):
    statements = list(inserts(table, key))
    adds = " ".join(sql.replace(f"FROM {table} r", "FROM (SELECT NEW.*) r") + ";" for _, sql in statements)
    removes = " ".join(
        f"DELETE FROM graph_{target} WHERE origin='{table}' AND owner=OLD.{key}::text;"
        for target in dict.fromkeys(target for target, _ in statements)
    )
    return f"""
        CREATE OR REPLACE FUNCTION graph_sync_{table}() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP <> 'INSERT' THEN {removes} END IF;
            IF TG_OP <> 'DELETE' THEN {adds} END IF;
            RETURN NULL;
        END $$"""


def install(conn):
    conn.execute(text("SELECT pg_advisory_xact_lock(117211)"))
    if conn.scalar(text("SELECT to_regclass('graph_edges') IS NOT NULL")):
        # Existing installs keep their index but pick up projection changes.
        for table, key in KEYS.items():
            conn.exec_driver_sql(sync_function(table, key))
        return
    for sql in DDL:
        conn.exec_driver_sql(sql)
    conn.exec_driver_sql("""
        CREATE FUNCTION graph_clear() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            DELETE FROM graph_names WHERE origin=TG_TABLE_NAME;
            DELETE FROM graph_edges WHERE origin=TG_TABLE_NAME;
            RETURN NULL;
        END $$""")
    for table, key in KEYS.items():
        # Block writes between the initial snapshot and trigger creation.
        conn.exec_driver_sql(f"LOCK TABLE {table} IN SHARE ROW EXCLUSIVE MODE")
        for _, sql in inserts(table, key):
            conn.exec_driver_sql(sql)
        conn.exec_driver_sql(sync_function(table, key))
        # Feed refreshes frequently change CVE scores without changing links.
        update = {
            "cves": "UPDATE OF id,cve_id",
            "cve_context": "UPDATE OF cve_id,packages,osv_checked",
        }.get(table, "UPDATE")
        conn.exec_driver_sql(f"""CREATE TRIGGER graph_clear AFTER TRUNCATE
            ON {table} EXECUTE FUNCTION graph_clear()""")
        conn.exec_driver_sql(f"""CREATE TRIGGER graph_sync AFTER INSERT OR {update} OR DELETE
            ON {table} FOR EACH ROW EXECUTE FUNCTION graph_sync_{table}()""")
    for sql in [*INDEXES, "ANALYZE graph_names", "ANALYZE graph_edges"]:
        conn.exec_driver_sql(sql)
