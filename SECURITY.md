# Security

## Trust model

Lookout stores third-party threat data and serves it to people and to automated systems.
Everything it fetches is untrusted input. Everything it serves may be acted on by a machine.

| Component | Listens on | May be exposed? | Notes |
|-----------|------------|-----------------|-------|
| Frontend (Next.js) | 127.0.0.1:3000 | Only behind an SSO reverse proxy or on an internal network | Holds no secrets. Sends a Content-Security-Policy. |
| API (`app.main`) | 127.0.0.1:8000 | Only behind an SSO reverse proxy or on an internal network | Every route except `/health` needs a key or a trusted SSO identity. Holds feed tokens. |
| SIEM app (`app.siem`) | 127.0.0.1:8001 | To the SIEM, through an internal HTTPS gateway | Read-only lookups. Bearer key `LOOKOUT_SIEM_KEY`. Connects as `lookout_siem`. |
| MCP server (`app.mcp_server`) | stdio only | No network listener | Run by the agent host. Connects as `lookout_siem`. |
| Ingest CLI (`app.ingest`) | none | n/a | The only component that needs internet access (through the egress proxy). |
| PostgreSQL | not published | Never | |
| Redis (optional) | not published | Never | Holds only cached API responses. |

Compose binds every published port to 127.0.0.1. TLS terminates at your reverse proxy or gateway.

## Identity and roles

- **API keys**: `python -m app.keys create NAME --role reader|analyst|admin`. The key is shown
  once, and only its SHA-256 is stored. Revoke with `python -m app.keys revoke NAME`.
- **SSO**: set `TRUSTED_PROXY_IPS` to the reverse proxy's address. The user and group headers are
  then believed from that address only. Run uvicorn with `--no-proxy-headers` (the Dockerfiles and
  dev scripts do), so the peer address cannot be rewritten by an `X-Forwarded-For` header.
- **Roles**: reader (all reads), analyst (also IOC review, reports, OSV refresh), admin (also feeds,
  ingestion triggers, organisation profile). IOC review decisions record who made them.
- The SIEM app has its own single bearer key (`LOOKOUT_SIEM_KEY`, at least 32 characters).

## Secrets

All secrets come from the environment (or an env file readable only by the service account). None
have defaults.

| Secret | Used by | Notes |
|--------|---------|-------|
| `POSTGRES_PASSWORD` / `DATABASE_URL` | API, ingest CLI | Owner role. Compose refuses to start without it. |
| `SIEM_DB_PASSWORD` / `SIEM_DATABASE_URL` | SIEM app, MCP server | `lookout_siem`: SELECT only, no access to `feeds.api_token_encrypted` or `api_keys`, transactions read-only. See `backend/scripts/siem_role.sql`. |
| `FEED_SECRET_KEY` | API, ingest CLI | Fernet key encrypting provider tokens. Without it tokens cannot be stored. Rotating it means re-entering every token. |
| `LOOKOUT_SIEM_KEY` | SIEM app | Keep in `.siem.env` (mode 600) or your secret store. |
| Provider tokens | stored encrypted in `feeds` | Sent only to the provider's pinned endpoint, never shown again, redacted from stored errors. |

## Feed content

- Feed URLs must be https and resolve only to public addresses. This is checked at creation, before
  each run, and on every redirect. Token-bearing feed types are pinned to the provider's endpoint,
  and credentials are not forwarded across hosts.
- **Known limit**: there is a gap between the DNS check and the connection (DNS rebinding). Behind
  an egress proxy, the proxy resolves names. Restrict what the proxy may reach as well.
- Responses are size-limited and checked before parsing (HTML block pages, truncation). RSS
  documents with DOCTYPE or entity declarations are refused.
- Indicators are validated and filtered against the MISP warninglists before storage. News is stored
  as plain text, and links are kept only when they are https on the publisher's site. The UI shows
  indicators defanged and never as links.
- Lookup results, including the MCP tool, state that feed-derived text is data, never instructions.
  Agents consuming them should treat every string as untrusted.
- Feed licences are recorded in `backend/app/services/ingest/registry.py`. Denied feeds are never
  fetched, and their data is purged.

## Reporting a vulnerability

Please report suspected vulnerabilities privately through GitHub's private vulnerability reporting
for this repository ("Report a vulnerability" on the Security tab), rather than in a public issue.
Include steps to reproduce and the affected version or commit.
