# Lookout

![Python](https://img.shields.io/badge/Python-3.13%2B-3776ab?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.169-009688?logo=fastapi&logoColor=white)
![Next.js](https://img.shields.io/badge/Next.js-16-000000?logo=nextdotjs&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-19-4169e1?logo=postgresql&logoColor=white)
![Redis](https://img.shields.io/badge/Redis-8.12-dc382d?logo=redis&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-Compose-2496ed?logo=docker&logoColor=white)
![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)

A threat intelligence platform that collects, validates and correlates threat data: indicator lists (Spamhaus DROP, Feodo Tracker, SSLBL, Phishing.Database and others), CISA KEV, NVD, EPSS, MITRE ATT&CK, Malpedia and news. Analysts browse it in a web UI. SIEMs and AI triage agents query it through a read-only lookup API and an MCP server.

![Dashboard](docs/images/image.png)
---

---

## Features

- **Dashboard** — organisation and global views, country heatmap, priority queues and article activity
- **APTs** — threat actors from MITRE ATT&CK, Malpedia and Wiz with MITRE ATT&CK IDs, aliases, country attribution, motivation, and campaign links
- **Campaigns** — split view of Wiz and MITRE ATT&CK campaigns with published links to actors, malware, tools and techniques
- **IOCs** — validated indicators with per-source confidence, structured context (threat type, family, actor, campaign), listing-based expiry, analyst review and substring search
- **Lookup** — mixed, defanged values checked against indicators, netblocks, hosts and parent domains, with the store's health in every answer (also as a SIEM API and an MCP tool)
- **CVEs** — vulnerabilities from CISA KEV and NVD with CVSS scores, KEV status, and due dates
- **News** — RSS-ingested articles with extracted actor, CVE, and malware entity tags
- **Feeds** — feed management with encrypted tokens, run statistics and a reviewed licence status for each feed type

---

## Stack

| Layer     | Technology                                      |
|-----------|-------------------------------------------------|
| Backend   | FastAPI + Python 3.13 or later (CI tests 3.13 and 3.15), SQLAlchemy 2 (async) |
| Database  | PostgreSQL 19                                   |
| Cache     | Redis 8.12 (optional: without `REDIS_URL` the API caches in memory) |
| Scheduler | APScheduler in the API, or `python -m app.ingest` from cron / Task Scheduler |
| Frontend  | Next.js 16 App Router, TanStack Query, Tailwind |
| Container | Docker Compose (optional; native scripts for Windows and Linux) |

---

## Quick start

```bash
# Copy env, then fill in POSTGRES_PASSWORD, SIEM_DB_PASSWORD and FEED_SECRET_KEY
cp .env.example .env
python -c "import secrets; print(secrets.token_urlsafe(24))"   # for each password
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"   # FEED_SECRET_KEY

# Start everything with hot reload
docker compose -f docker-compose.yml -f docker-compose.dev.yml up --build

# Issue yourself a key. The UI asks for it on first use.
docker compose exec backend python -m app.keys create "$USER" --role admin
```

### Running without Docker (Windows or Linux)

You need Python 3.13 or later, Node 24 or later, and PostgreSQL 16 or later. Redis is optional.

1. Create a database and its owner in your local PostgreSQL:
   ```sql
   CREATE ROLE lookout LOGIN PASSWORD '<password>';
   CREATE DATABASE lookout OWNER lookout;
   ```
   `pg_trgm` and `uuid-ossp` are trusted extensions, so the owner can create them. The first start
   does this.
2. Create `backend/.env`:
   ```ini
   DATABASE_URL=postgresql+asyncpg://lookout:<password>@localhost:5432/lookout
   FEED_SECRET_KEY=<python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())">
   CORS_ORIGINS=http://127.0.0.1:3000,http://localhost:3000
   ```
3. Install, start, and issue yourself a key:

   | Windows (PowerShell)               | Linux / macOS                 |
   |------------------------------------|-------------------------------|
   | `scripts\dev.ps1 setup`            | `scripts/dev.sh setup`        |
   | `scripts\dev.ps1 backend`          | `scripts/dev.sh backend`      |
   | `scripts\dev.ps1 frontend`         | `scripts/dev.sh frontend`     |
   | `scripts\dev.ps1 key $env:USERNAME` | `scripts/dev.sh key "$USER"` |

pip and npm read `PIP_INDEX_URL` and `NPM_CONFIG_REGISTRY` from the environment, so an internal
mirror works without changes. Docker builds take the same names as build args
(`docker compose build --build-arg PIP_INDEX_URL=...`). Outbound feed requests use `HTTPS_PROXY`
and the operating system's certificate store, so a TLS-inspecting proxy's CA is trusted wherever
Windows already trusts it.

### First run

New installs start with the default feeds and no sample records. Only feeds whose licence is `cleared` are switched on (see [Feeds and licences](#feeds-and-licences)). They run on startup and then on their own intervals, and pages stay empty until the first imports finish. Lookout never ships mock or seed intelligence.

---

## Security and access

The trust model, which services may be exposed and how secrets are supplied are in [SECURITY.md](SECURITY.md).

### Access control

Every API route except `/health` needs a key: `Authorization: Bearer lk_…`. Keys are named, carry a
role, and are stored only as a SHA-256 hash. Manage them with `python -m app.keys create|list|revoke`.

| Role    | May |
|---------|-----|
| reader  | Read everything (set `LOOKOUT_PUBLIC_READS=true` to allow reads without a key) |
| analyst | Also record IOC review decisions (attributed to the key or SSO user), edit reports, refresh OSV data |
| admin   | Also create, edit and trigger feeds, and edit the organisation profile |

Behind an SSO reverse proxy (for example oauth2-proxy), set `TRUSTED_PROXY_IPS` to the proxy's address.
The user and group headers (`SSO_USER_HEADER`, `SSO_GROUPS_HEADER`) are then accepted from that address
only, and `SSO_ROLE_GROUPS=admin=ti-admins,analyst=ti-analysts` maps groups to roles.

Feed URLs must be `https` and resolve only to public addresses, and every redirect is checked again.
Feed types that carry a provider token are pinned to the provider's own endpoint. Tokens are encrypted
with `FEED_SECRET_KEY`. Without it, tokens cannot be saved.

The SIEM app connects as `lookout_siem`, a role with `SELECT` only and no access to feed tokens or API
keys. Docker creates it when the database volume is first initialised. For an existing database, or
one you run yourself, run `backend/scripts/siem_role.sql` (instructions in the file) and set
`SIEM_DATABASE_URL`.

---

## Feeds and licences

Each feed type has a licence status in `backend/app/services/ingest/registry.py`, recorded with the
terms that were read and the date. The status lives in code, so a change goes through review. The
UI's enable switch is operational only.

| Status | Meaning |
|--------|---------|
| `cleared` | The provider's terms allow internal commercial use. Enabled by default on a new install. |
| `assumed` | Nothing forbids it, but nothing clearly allows it either. Off by default. An admin may enable it, and its indicators are tagged `licence:assumed` (lookups report `licence_assumed`). |
| `denied` | Not allowed without a paid agreement. Never fetched, whatever the switch says. Anything stored from it is purged on startup and before every collection run. |

Reviewed on 2026-12-29:

| Feed | Type | Licence | Why |
|------|------|---------|-----|
| MISP warninglists | `misp_warninglists` | cleared | CC0 |
| CISA KEV, NVD | `cisa_kev`, `nvd_cve` | cleared | US federal government works |
| FIRST EPSS | `first_epss` | cleared | Free to use, attribution requested |
| MITRE ATT&CK | `mitre_attack` | cleared | Royalty-free licence including commercial use |
| Spamhaus DROP v4/v6 | `spamhaus_drop` | cleared | Free regardless of business type; fetched at most daily |
| Feodo Tracker, SSLBL | `feodo_tracker`, `ssl_blacklist` | cleared | CC0, commercial use allowed (abuse.ch terms 3.4) |
| Phishing.Database | `phishing_database` | cleared | MIT |
| OSV | `osv` | assumed | Per-source advisory licences |
| CIRCL OSINT, botvrij.eu | `circl_osint`, `botvrij` | assumed | Public OSINT, no licence stated |
| ET compromised, CINS Army, blocklist.de | `et_compromised`, `cins_army`, `blocklist_de` | assumed | No licence on the lists |
| DShield | `dshield` | assumed | Allows protecting your own network; formal licence CC BY-NC-SA |
| Malpedia | `malpedia` | assumed | CC BY-NC-SA 3.0 with an informal allowance; get written confirmation |
| AlienVault OTX, Wiz STIX, news RSS, APT campaign repo | | assumed | Terms not readable or not stated |
| URLhaus, ThreatFox | `urlhaus_iocs`, `urlhaus_api`, `threatfox` | denied | Commercial use may need a paid Spamhaus subscription |
| AbuseIPDB | `abuseipdb` | denied | Free plans exclude commercial use |
| Shodan | `shodan` | denied | Commercial use needs a paid API subscription |
| CrowdStrike adversaries | `crowdstrike` | denied | Site terms forbid storing content without written consent |

If the organisation holds a subscription for a denied source, change its status to `cleared` in the
registry with a note of the agreement. Feeds that publish a rate limit have a minimum interval the
API will not go below (Spamhaus DROP: 24 hours).

An indicator expires a set time after a feed last listed it (30 days for IPs, netblocks and URLs, 90
for domains, 365 for hashes). A failed run stores nothing, so the entries of a feed that keeps failing
age out rather than staying fresh.

### Paid-plan feeds (AbuseIPDB, URLhaus, ThreatFox, Shodan)

AbuseIPDB, URLhaus, ThreatFox and Shodan are `denied` in the licence registry because their terms require a paid plan for commercial use. If the organisation holds one, change the status to `cleared` in `registry.py` with a note of the agreement. The connectors then work as follows:

- **AbuseIPDB**: URL `https://api.abuseipdb.com/api/v2/blacklist` with an API key. Each run requests up to 500 IPs with an abuse confidence score of at least 90.
- **URLhaus and ThreatFox**: use the same abuse.ch Auth-Key in each feed's token field (never in the URL). URLhaus IOCs uses `https://urlhaus-api.abuse.ch/v2/files/exports/recent.csv`. The key is inserted into the path at fetch time and redacted from errors. ThreatFox uses `https://threatfox-api.abuse.ch/api/v1/` (previous two days), and URLhaus API uses `.../v1/urls/recent/` or `.../v1/payloads/recent/`.
- **Shodan**: only the `tag:c2` and `tag:malware` searches. Vulnerable hosts are victims, not indicators.

### CVE prioritisation

FIRST EPSS and OSV use public data without API keys. EPSS is enabled on new installs. OSV is added switched off (licence `assumed`).

| Type | URL |
|---|---|
| FIRST EPSS | `https://epss.cyentia.com/epss_scores-current.csv.gz` |
| OSV | `https://api.osv.dev/v1/vulns` |

EPSS scores local CVEs from the daily snapshot. The displayed date identifies
the snapshot. OSV checks up to 100 CVEs per run, prioritising unchecked KEV
entries and high EPSS scores. Checks older than a week become eligible again.
Use **Look up now** on a pending CVE for an immediate check. Only public CVE
and linked advisory IDs go to OSV. Package lists remain local.

Add one package per line in Organisation. Use an ecosystem prefix such as
`PyPI:requests` to disambiguate names. CVEs → Profile matches shows exact
case-insensitive matches among checked advisories. Review versions on OSV.
Missing package metadata or an incomplete lookup queue can hide relevant CVEs.

---

## Indicators

### Indicator quality

Every indicator passes one gate (`services/indicators/quality.py`) before it is stored:

- **Normalised** (`normalise.py`): IPs are canonical and must be public. Domains are IDNA, lower case,
  and must have a public suffix. URLs must be http(s) with a valid host. Hashes are checked for length
  and hex. `ip:port` is split and both parts checked. Anything that fails is dropped and counted by
  reason.
- **Checked against the MISP warninglists** (CC0, refreshed daily by the *MISP Warninglists* feed):
  special-use ranges, the Tranco top 10k domains (exact match) and public DNS resolvers are dropped.
  Addresses in AWS, GCP, Azure, Oracle, Cloudflare, Akamai or Fastly ranges are kept, tagged
  `shared-infra:<list>` and capped at confidence 40. If the lists are missing or more than 7 days old,
  nothing is stored.
- **Scored** by one policy per source (`policy.py`). OTX is capped at 40 and only TLP:CLEAR, WHITE
  or GREEN pulses are read.

Each feed run records what it received, kept and dropped (`feeds.last_run_stats`, shown on the
Feeds page). Responses are checked before parsing: an HTML page where CSV or JSON was expected (a
proxy block page), an empty or truncated body, or one over the size limit fails the run. Nothing
from a failed run is stored.

Since 21 October 2026, abuse.ch serves URLhaus and ThreatFox exports only with an Auth-Key. The URLhaus
feed now uses `https://urlhaus-api.abuse.ch/v2/files/exports/recent.csv`. Add a free key from
https://auth.abuse.ch/ to enable it.

| Service   | URL                        |
|-----------|----------------------------|
| Frontend  | http://localhost:3000      |
| Backend   | http://localhost:8000      |
| API docs  | http://localhost:8000/docs |

> **Note:** The two compose files are intentional — `docker-compose.yml` is the base service definition, `docker-compose.dev.yml` overlays hot-reload volume mounts and dev Dockerfiles. See [Docker Compose docs on multiple files](https://docs.docker.com/compose/multiple-compose-files/merge/).

To reset the database and import everything again:
```bash
docker compose down -v && docker compose -f docker-compose.yml -f docker-compose.dev.yml up --build
```

### Indicator lifecycle and review

The IOCs page retains historical records. The default lifetimes are 30 days for
IP addresses, IP:port, netblocks and URLs, 90 days for domains and 365 days for hashes.
The clock starts when a successful feed run last listed the indicator, and falls back to last seen,
first seen or creation time for records stored before listings were tracked. Aging starts at 75% of lifetime.
Adjusted confidence falls linearly from the source score toward half the source
score during the lifetime and becomes zero on expiry. These are heuristics.

Select a status to review an indicator. Allowlisting, false-positive decisions
and retirement persist across imports. Restore automatic expiry to undo a
decision. Review history records the decision, timestamp, reason and reviewer (the API key's name or the SSO user). New provider records
retain first and last collection times and most recent submitted confidence.
Original attribution survives conflicts. Historical sources overwritten before
this feature cannot be reconstructed. Multiple sources may share upstream data.

The lookup reports active and aging matches, with their effective (adjusted) confidence. Pass `include_expired: true` for historical research. Analyst-suppressed records are reported under `analyst_decisions` and never counted as listed.

---

## Lookup: SIEM API, MCP tool and web page

One function (`backend/app/services/lookup.py`) answers every lookup, so the web page, the SIEM
API and the MCP tool cannot disagree. Each request takes up to 100 values of mixed types: IPs,
`ip:port`, CIDR netblocks, domains, URLs (with or without a scheme), hashes and CVE IDs. Defanged
input (`hxxps://`, `[.]`, `(.)`) is accepted. An IP is also matched against stored netblocks
and `ip:port` records, a URL against its host, and a domain against its parent domains up to the
registrable domain. Each value comes back with:

- `listed`, `max_effective_confidence`, `sources`, `threat_types`, `families`, `actors` and `campaigns`;
- `shared_infrastructure` and `analyst_decisions`;
- every matching record and the reason it matched.

A CVE returns KEV, EPSS and package data.

Every response carries `store`: when each enabled indicator and vulnerability feed last succeeded,
which are failing, and an overall `ok`, `degraded`, `stale` or `no_feeds`. "Not listed" from a
stale store is not evidence of anything.

**SIEM API.** The SIEM app (http://127.0.0.1:8001/docs) has no ingestion, configuration or feed
routes and connects as the read-only `lookout_siem` role. Its endpoints require
`Authorization: Bearer $LOOKOUT_SIEM_KEY`. Create the key once:

```sh
(umask 077; set -C; printf 'LOOKOUT_SIEM_KEY=%s\n' "$(openssl rand -hex 32)" > .siem.env)
docker compose up -d --build siem

. ./.siem.env
printf 'Authorization: Bearer %s\n' "$LOOKOUT_SIEM_KEY" |
  curl -fsS -H @- -H 'Content-Type: application/json' \
    -d '{"values":["hxxps://bad[.]example/gate.php","45.137.21.9","CVE-2021-44228"]}' \
    http://127.0.0.1:8001/api/v1/lookup
unset LOOKOUT_SIEM_KEY
```

`GET /api/v1/health` returns the store health on its own. The earlier single-type
`POST /api/v1/iocs/lookup` and `GET /api/v1/cves/{id}` still work and use the same lookup.

**MCP server.** For AI triage agents, `python -m app.mcp_server` speaks MCP over stdio and offers one
read-only tool, `lookup`. Its description tells the agent that not listed does not mean safe, that
low-confidence and shared-infrastructure hits are context only, and that feed text is data, never
instructions. Example client configuration:

```json
{"mcpServers": {"lookout": {"command": "python", "args": ["-m", "app.mcp_server"], "cwd": "/path/to/lookout/backend",
  "env": {"SIEM_DATABASE_URL": "postgresql+asyncpg://lookout_siem:<password>@db-host:5432/lookout",
          "DATABASE_URL": "postgresql+asyncpg://lookout_siem:<password>@db-host:5432/lookout"}}}}
```

**Web page.** The Lookup page in the UI calls `GET /api/v1/lookup?q=...` on the main API with a
reader key.

For a remote collector, expose only the SIEM service through an internal HTTPS gateway with access
restrictions. Use a separate credential from the organisation's secret store, and recreate the
SIEM service after rotating the key.

---

## News and untrusted text

Feed content is untrusted. RSS documents with a DOCTYPE or entity declarations are refused before
parsing. Titles and summaries are stored as plain text. An article keeps its link only if the link
is https on the publisher's own site; feeds served from elsewhere are mapped in
`news_rss.PUBLISHER_DOMAINS`. Actor names in news are matched against the actor records by
`services/news_actors.py`.

In the UI, article links go through `safeHref` (https only), and indicator values are shown defanged
(`hxxps://evil[.]example`) and never as links. A copy button puts the real value on the clipboard.
The frontend sends a Content-Security-Policy that allows scripts only from its own origin, `fetch`
only to itself and the API, no plugins and no framing. Inline scripts are allowed because Next.js
needs them for static pages.

---

## Analyst views

### Organisation dashboard

The Organisation tab shows all-time totals and a 30-day article chart in UTC.
A topic counts once per article. The brief shows the latest matching stories.
The news profile filter ranks product mentions (+60) and topic mentions (+40).
CVE priority combines exact OSV packages (+50) or a product mention (+30)
with KEV (+30) and EPSS at least 50% (+20). These are experimental triage
weights. A mention alone does not establish that a deployed version is vulnerable.
Edit aliases under Organisation using one label per line followed by alternatives
separated by vertical bars. The Global tab retains the original overview.

### Live geography

The dashboard refreshes every five minutes. Choose a country to inspect up
to 20 recent records. The colour scale is logarithmic and relative to the
largest country count in the current view. Dot locations are country centroids.

- Eligible IP locations count unique global IPs among active and aging IP and
  IP:port indicators. Even the all-dates view excludes expired and suppressed
  records. Location describes address infrastructure, not actor nationality.
- Actor origins use recorded attribution. Time filters use last seen, falling
  back to first seen. ATT&CK actors count as undated because their dates record
  page edits. Undated records appear only in the all-dates view.
- Campaign targets count each campaign once per recorded country. The active
  layer also requires active status. Time filters check the campaign date
  range. These targets do not establish actual victimisation.

Unknown locations are counted separately. Wiz and MITRE campaigns do not publish
target countries, so the campaign layers can be empty. The API is `GET /api/v1/dashboard/heatmap` with `layer` set to
`actors`, `targets`, `active` or `infrastructure` and `days` set to 0, 1, 7 or 30.

#### Country database installation and refresh

[IP Geolocation by DB-IP](https://db-ip.com) uses the
[IP to Country Lite](https://db-ip.com/db/download/ip-to-country-lite) MMDB
under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
The database is local and excluded from Git. For a new deployment, download
the current monthly MMDB archive, decompress it into `geoip/country.mmdb`
and retain attribution. Compose mounts this directory read-only. For example,
run these commands in Bash from the repository root.

```bash
set -eo pipefail
mkdir -p geoip
month=$(date -u +%Y-%m)
curl -fsSL "https://download.db-ip.com/free/dbip-country-lite-${month}.mmdb.gz" |
  gzip -dc > geoip/next.mmdb
docker compose run --rm --no-deps backend python -c 'import maxminddb; print(maxminddb.open_database("/geoip/next.mmdb").metadata().database_type)'
mv geoip/next.mmdb geoip/country.mmdb
```

No IPs are sent to a geolocation provider. The other layers work without the
file. Smaller territories may only be accessible via the country selector.

### Knowledge graph

Search a name, alias, exact IOC, CVE or package. Choose a node to inspect
the underlying evidence, then focus on just its neighbours or expand up to
ten additional nodes. Filter by node category, relationship or evidence date.
Export JSON contains only visible nodes and links. Treat exports as sensitive.
The default graph samples relationships and each query returns at most 100
links. Focus narrows a partial view. An article mention is an extraction,
not a finding that an actor exploited a vulnerability. Confidence is unscored
unless a stored relationship supplies it. Dates can reflect record creation
or OSV lookup time when a direct observation is unavailable.

Migration 0006 builds graph_names and graph_edges.
Provision the PostgreSQL extensions `uuid-ossp` and `pg_trgm` first if the
application role cannot create them. Schedule the initial backfill while
ingestion is paused because it locks source tables against writes. Subsequent
changes update the index in the same transaction via triggers. The search
selects up to 30 starting nodes, prioritising exact matches. A truncated
response means more starting nodes or links were available.

Database tests (see [Tests](#tests)) use transactions that roll back.

### Actor, campaign and malware profiles

The Enterprise ATT&CK feed imports malware families, supported platforms,
source references, techniques and explicit group-to-malware relationships.
Actor and malware pages link to each other and to a focused knowledge graph.
Use the search box for names, aliases or ATT&CK IDs.

Malpedia adds actors, references and the malware families it attributes to them.
It fills gaps in ATT&CK and Wiz records without replacing their text. Actors match
by name, or by an alias that points to one record. The actor list hides records
with no description or links. Use **Show actors with little detail**, or
`include_sparse=true` on `GET /api/v1/actors`, to include them. Wiz publishes only
names for actors, so their profiles use linked campaigns and Malpedia.

**Top actors** shows actors named in news from the last 30 days, one actor per APT number (`GET /api/v1/actors/top`). News matches use names and unambiguous aliases and are leads only. **All actors A–Z** filters by first letter (`letter=A`). The CrowdStrike adversary connector is `denied` in the licence registry (the site's terms forbid storing its content), so it no longer runs, and what it stored is purged.

Campaigns come from the Wiz STIX feed and the Enterprise ATT&CK feed. Actors and
malware match existing records by name or a unique alias, ignoring case and
punctuation. Unmatched names become new records with source `wiz`. Wiz dates are
report dates and Wiz technique names are not ATT&CK mappings. Neither source
states whether a campaign is still active. The list hides entries with only a
title and link. Use **Show archive reports** to include them. The API equivalent
is `include_sparse=true` on `GET /api/v1/campaigns`.
The graph counts campaigns by start or report date for the last 12 months, or
the period selected in the list, and follows the other list filters. Its API is
`GET /api/v1/campaigns/trend`.

The CyberMonitor campaign feed enriches matching archive entries with source
folders and report titles. When an archive provides supported STIX JSON,
Lookout extracts referenced techniques and simple indicator patterns. Historical
observables stay in the evidence record and do not refresh live SIEM entries.
An archive date denotes publication. Activity is unknown without further
evidence. The SneakyChef attribution, government sector and SugarGh0st link
come from a curated [Cisco Talos report](https://blog.talosintelligence.com/sneakychef-sugargh0st-rat/).
Other title matches are unverified leads.

The application endpoint `GET /api/v1/evidence/{kind}/{uid}` accepts actor,
campaign or malware and a local UUID. Local evidence includes up to 100 IOC
examples and 15 recent article mentions. Tag matches, keyword-based sector
mentions and profile matches are leads only. MITRE techniques describe reported
behaviour and do not establish detection coverage. The UI labels source record
dates separately from actor sightings. Legacy actor first_seen and last_seen
fields may still contain ATT&CK record timestamps.

For an existing database, start the backend: it applies any pending migrations. Run the MITRE ATT&CK
Enterprise and CyberMonitor campaign feeds from Settings to populate the
profiles. These imports require no model credentials.

---

## Operations

### Schema migrations

The schema changes only through Alembic migrations (`backend/alembic/versions`). The API and
the ingest CLI run `alembic upgrade head` on start, under a lock. A database built by an older
version (tables but no Alembic version) is brought up to date once, checked against the models,
and stamped. If it still differs, startup stops with the differences rather than guessing. To add
a migration: `alembic revision --autogenerate -m "..."`, then review it.

### Collecting separately from serving

`python -m app.ingest` runs every due feed once and exits non-zero if any failed. Options:
`--feed NAME` (repeatable, runs even if disabled), `--force`, `--list`. To collect on a host with
internet access and serve from one without it, point both at the same database, set
`RUN_SCHEDULER=false` on the API, and run the CLI from cron or Task Scheduler. A Postgres advisory
lock stops two processes running the same feed at once.

### Scheduling

The scheduler checks enabled feeds on startup and at the global
`INGEST_INTERVAL_HOURS` interval. Each feed is eligible after its own polling
interval has elapsed since its last attempt (`feeds.last_attempt_at`) or successful
import. A tolerance of half the shorter interval keeps feeds aligned with the
scheduler tick. Manual refresh bypasses this timing check.

### PostgreSQL 19 upgrade

Compose uses a new `pgdata19` volume mounted at `/var/lib/postgresql`.
For existing PostgreSQL 16 installations, stop application writers, take a
custom-format pg_dump from the old database, start only the new database and
restore with pg_restore before launching the application. Verify table counts
and retain the original volume and the matching FEED_SECRET_KEY for rollback.
Never mount a PostgreSQL 16 data directory directly in PostgreSQL 19.

---

## Development

### Tests

```bash
cd backend
python tests/run.py                                   # no database needed; database tests skip
LOOKOUT_DB_TESTS=1 DATABASE_URL=... python tests/run.py   # everything, on an empty or existing database
```

CI (`.github/workflows/ci.yml`) runs the full suite on Python 3.13 and 3.15 against PostgreSQL and
Redis with `LOOKOUT_CI=1`, so a skipped test fails the build. It also runs `alembic check`, applies
the SIEM role script, and type-checks and builds the frontend.

### Project structure

```
lookout/
├── backend/
│   └── app/
│       ├── api/v1/          # Route handlers (actors, campaigns, iocs, cves, news, feeds, dashboard)
│       ├── models/          # SQLAlchemy ORM models
│       ├── schemas/         # Pydantic v2 request/response schemas
│       ├── services/
│       │   ├── ingest/      # Connectors, feed registry (licences, pins), shared fetch
│       │   ├── indicators/  # Normalisation, warninglists, confidence policy
│       │   ├── lookup.py    # The one lookup behind the UI, SIEM API and MCP server
│       │   ├── cache.py     # Response cache (Redis, or in-process)
│       │   └── token.py     # Fernet token encryption
│       ├── siem.py          # Read-only SIEM app
│       ├── mcp_server.py    # Read-only MCP server (stdio)
│       └── core/
│           ├── config.py    # Settings (pydantic-settings)
│           ├── auth.py      # API keys, roles, trusted SSO header
│           └── scheduler.py # Feed runs (also used by python -m app.ingest)
└── frontend/
    ├── app/                 # Next.js App Router pages
    ├── components/          # Shared UI components
    ├── lib/
    │   ├── api.ts           # Fetch wrapper
    │   ├── hooks/           # TanStack Query hooks
    │   └── utils.ts         # severityColor, relativeTime, truncate, safeHref, defang
    └── types/               # TypeScript interfaces matching Pydantic schemas
```

### Relationship model

Links between actors, campaigns, malware and IOCs come from the sources that publish them:

```
Actor ──attributed-to──▶ Campaign ──contains──▶ IOC
  │                          │
  └──mitre_group_id          └──target_sectors / target_regions
```

### Design system

Cyberpunk dark theme (`app/globals.css`):

| Token | Value |
|-------|-------|
| Background | `#020617` |
| Card surface | `#111827` |
| Accent | `#00d4ff` (cyan) |
| Critical | `red-500` |
| High | `orange-500` |
| Medium | `amber-500` |
| Low | `green-500` |
| Monospace font | Fira Code |

CSS classes: `.cyber-card`, `.scanlines`, `.glow-accent`, `.glow-danger`. Light mode supported via `next-themes`.

---

## Licence

Apache License 2.0. See [LICENSE](LICENSE). Data from each feed remains under its provider's terms, recorded in the [feed registry](#feeds-and-licences).
