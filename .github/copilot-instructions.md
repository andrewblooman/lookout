# Lookout Copilot Instructions

## Build, test, and lint commands

```bash
# Start the full stack with hot reload
docker compose -f docker-compose.yml -f docker-compose.dev.yml up --build

# Without Docker (Windows: scripts\dev.ps1 with the same subcommands)
scripts/dev.sh setup && scripts/dev.sh backend    # and, in another shell, scripts/dev.sh frontend

# Backend tests (database tests run when LOOKOUT_DB_TESTS=1 and DATABASE_URL points at PostgreSQL)
cd backend && python tests/run.py
# A single module
cd backend && python -m unittest discover -s tests -p "test_lookup.py"

# Schema check: migrations must match the models
cd backend && alembic check

# Frontend type check and production build
cd frontend && npm run lint && npm run build
```

## High-level architecture

- Lookout is a FastAPI backend plus a Next.js 16 App Router frontend, backed by PostgreSQL, with Redis optional. A separate read-only SIEM app (`app/siem.py`) and a stdio MCP server (`app/mcp_server.py`) serve lookups.
- Backend startup (`backend/app/main.py`) runs Alembic migrations, adds default feeds, purges data from feeds the licence registry denies, then starts APScheduler unless `RUN_SCHEDULER=false`. `python -m app.ingest` runs the same feed collection once from the command line.
- Feed ingestion is database-driven. Enabled `feeds` rows are dispatched through the registry in `backend/app/services/ingest/registry.py`, which also holds URL pins, licences and minimum intervals.
- Every indicator passes `services/indicators/quality.py` before storage, and every lookup goes through `services/lookup.py`.
- Pages are `"use client"` components that call TanStack Query hooks in `frontend/lib/hooks/useQuery.ts`, which use `frontend/lib/api.ts` (sends the API key) to talk to the backend.

## Key conventions

- Keep backend database access async (`AsyncSession` via `Depends(get_db)`).
- Write routes need `Depends(require("admin"|"analyst"))` from `app/core/auth.py`.
- Outbound HTTP only through `services/ingest/fetch.py` (`fetch_client`, `fetch(..., expect=...)`).
- Feed API tokens stay encrypted at rest (`services/token.py`, needs `FEED_SECRET_KEY`) and hidden in responses (`has_token` only).
- Schema changes are Alembic migrations. Never call `create_all`.
- Route ordering matters in `backend/app/api/v1/iocs.py`: keep `/summary` above `/{ioc_id}`.
- Backend Pydantic schemas and `frontend/types/index.ts` must match.
- External links go through `safeHref`. Indicator values render through `components/IndicatorValue.tsx`, defanged.
- No mock or seed intelligence anywhere.

## Relevant MCP server

- `Playwright` is useful for browser smoke checks against the frontend at `http://localhost:3000`. Paste an API key into the prompt the UI shows on the first 401.
- Good targets: the dashboard, Lookup, IOC filters and search, CVE and news listings, and feed management under `/settings/feeds`.
