# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Overview

Lookout is a threat intelligence platform. It collects indicator lists, vulnerability data (CISA KEV, NVD, EPSS, OSV), MITRE ATT&CK, Malpedia and security news, validates and scores what it stores, and serves it to analysts (web UI) and to automated triage (read-only SIEM API and MCP server). The stack is **FastAPI + Python 3.13 or later** (CI runs 3.13 and 3.15) and **Next.js 16 App Router**. Docker Compose is optional; `scripts/dev.ps1` and `scripts/dev.sh` run it natively.

---

## Running the stack

```bash
# Docker, with hot reload
docker compose -f docker-compose.yml -f docker-compose.dev.yml up --build

# Without Docker (needs a local PostgreSQL and backend/.env with DATABASE_URL; Redis optional)
scripts/dev.sh setup        # Windows: scripts\dev.ps1 setup
scripts/dev.sh backend      # API on 127.0.0.1:8000, migrates on start
scripts/dev.sh frontend     # UI on 127.0.0.1:3000
scripts/dev.sh key "$USER"  # issue an admin API key
```

| Service   | URL                          |
|-----------|------------------------------|
| Frontend  | http://localhost:3000        |
| Backend   | http://localhost:8000        |
| API docs  | http://localhost:8000/docs   |
| SIEM app  | http://localhost:8001/docs   |

Settings come from `.env` (Compose) or `backend/.env` (native); see `.env.example`. `FEED_SECRET_KEY` is required to store feed tokens. There is no fallback key.

---

## Development commands

```bash
# Backend tests. Without LOOKOUT_DB_TESTS, database tests skip.
cd backend && python tests/run.py
# Everything, against an empty or existing database (migrated first). LOOKOUT_CI=1 fails on any skip.
cd backend && LOOKOUT_DB_TESTS=1 DATABASE_URL=postgresql+asyncpg://... python tests/run.py

# Schema: migrations are the only way it changes
cd backend && alembic revision --autogenerate -m "..." && alembic check

# Frontend type check and build
cd frontend && npm run lint && npm run build

# Collect due feeds once (exit 1 if any failed)
cd backend && python -m app.ingest [--feed NAME] [--force] [--list]
```

Every API route except `/health` needs `Authorization: Bearer lk_...` (`python -m app.keys create NAME --role reader|analyst|admin`).

---

## Initial data

There is no seed or sample intelligence. `ensure_default_feeds()` in `services/ingest/default_feeds.py` adds the default feeds; on a new install only feeds whose licence is `cleared` are switched on. Do not add mock records. Test fixtures are minimal synthetic feed bodies only.

---

## Backend architecture

All source is under `backend/app/`.

**Startup sequence** (`main.py` lifespan):
1. `ensure_schema()` (`db/migrate.py`): `alembic upgrade head` under an advisory lock; adopts and stamps databases built by the old `create_all` startup
2. `ensure_default_feeds()`, then `licences.enforce()` (purges data from denied feeds)
3. If `RUN_SCHEDULER` (default true): APScheduler plus an immediate `run_all_feeds()`

**Request path**: `main.py` → `api/v1/router.py` (applies `core/auth.baseline`) → route files → models/services.

**Key conventions**:
- All DB access is async via SQLAlchemy 2.x `AsyncSession` (`Depends(get_db)`). The SIEM app and MCP server use `db/readonly.py` (read-only role, read-only transactions).
- Write routes declare `Depends(require("admin"|"analyst"))`. The router-level baseline already demands a key for every route, and analyst for any write, so a new route cannot be left open by mistake.
- Feed types live in `services/ingest/registry.py`: handler, pinned URLs/hosts for token-bearing types, licence (`cleared`/`assumed`/`denied` with the terms read), indicator source names, minimum fetch interval. Add a new connector there; the scheduler dispatches from it.
- Every outbound request goes through `services/ingest/fetch.py` (`fetch_client()` + `fetch(..., expect=...)`): https only, public addresses only, checked redirects, size limit, block-page and truncation detection.
- Every indicator goes through `store_indicators` (`services/lifecycle.py`), which runs `services/indicators/quality.qualify`: normalisation, MISP warninglists, per-source confidence (`indicators/policy.py`). Ingestors collect a whole run and store it in one transaction.
- Lookups (web, SIEM, MCP) all call `services/lookup.py`. Do not add a second matcher.
- The response cache (`services/cache.py`) uses Redis when `REDIS_URL` is set and process memory otherwise.
- Feed text is untrusted: news is stored as plain text (`services/text.py`), links only if https on the publisher's site.
- `GET /api/v1/iocs/summary` is declared before `/{ioc_id}` in `api/v1/iocs.py` to avoid a path conflict.

**Adding a new data type**:
1. Add a SQLAlchemy model in `models/` and import it in `models/__init__.py`
2. `alembic revision --autogenerate`, review it, and keep `alembic check` clean
3. Add a Pydantic schema in `schemas/` and a route file in `api/v1/`, registered in `api/v1/router.py`
4. Add a connector to the feed registry, with its licence, if it has a source

---

## Frontend architecture

All source is under `frontend/`.

**Data flow**: Pages → TanStack Query hooks (`lib/hooks/useQuery.ts`) → `lib/api.ts` (adds the API key from sessionStorage; a 401 opens `ApiKeyGate`) → FastAPI at `NEXT_PUBLIC_API_URL`.

**Key conventions**:
- Every page is a `"use client"` component using TanStack Query.
- All API types are defined in `types/index.ts` and must match the Pydantic response schemas.
- `lib/utils.ts` provides `severityColor`, `severityBg`, `relativeTime`, `truncate`, `safeHref` and `defang`. External links must go through `safeHref`. Indicator values render through `components/IndicatorValue.tsx` (defanged, never a link).
- `next.config.ts` sets the Content-Security-Policy. New external origins must be added there.
- Theme is handled by `next-themes` with `attribute="class"`. CSS custom properties and `.light` / `.dark` overrides live in `app/globals.css`.

**Adding a new page**:
1. Create `app/<name>/page.tsx` as a `"use client"` component
2. Add a query hook in `lib/hooks/useQuery.ts`
3. Add the nav link in `components/layout/Sidebar.tsx` (`NAV` array)

---

## Database schema summary

| Table           | Key columns / notes |
|-----------------|---------------------|
| `actors`        | Threat actor profiles; `mitre_group_id` links to ATT&CK |
| `campaigns`     | Linked to `actors`; `target_sectors[]` and `target_regions[]` are Postgres arrays |
| `iocs`          | Unique on `(type, value)`; `network` (cidr, GiST) for netblocks; `last_listed_at` drives expiry; trigram index on `value` |
| `ioc_sources`   | One row per provider: confidence, `threat_type`, `families`, `actors`, `campaigns`, first/last recorded |
| `ioc_reviews`   | Analyst decisions with `reviewer` |
| `cves`          | Unique on `cve_id`; `kev_status` + `kev_due_date` from CISA; `cve_context` holds EPSS and OSV |
| `news`          | Unique on `url` (https link or `urn:lookout:article:...`); plain-text title and summary |
| `feeds`         | Drives the scheduler; `api_token_encrypted` (Fernet), `last_attempt_at`, `last_run_stats` |
| `warninglists`  | MISP warninglists used to suppress and tag indicators |
| `api_keys`      | Named keys with a role; only the SHA-256 is stored |
| `relationships` | Generic source/target graph edges; no FK constraints |

---

## Design system

The UI follows a cyberpunk dark theme defined in `app/globals.css`:
- Background: `#020617`, card surface: `#111827`, accent: `#00d4ff` (cyan)
- Severity colours: critical = red-500, high = orange-500, medium = amber-500, low = green-500
- Monospace values (CVE IDs, hashes, IOC values) use `font-mono` (`Fira Code`)
- Custom CSS classes: `.cyber-card` (bordered card with top-edge glow), `.scanlines` (subtle overlay), `.glow-accent` / `.glow-danger` (text-shadow)
- Light mode uses the same accent palette on a white/slate-50 background
