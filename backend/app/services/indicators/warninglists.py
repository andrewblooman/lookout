"""Known-good and shared-infrastructure suppression from the MISP warninglists (CC0).

- SUPPRESS lists name things that are never an indicator: special-use ranges, the most
  visited domains and public DNS resolvers. Exact matches are dropped.
- SHARED lists name cloud and CDN ranges. Attackers rent these too, so matches are kept,
  tagged ``shared-infra:<list>`` and capped in confidence.

If any list is missing or stale, ingestion stops rather than store unfiltered data.
"""
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address, ip_network

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert

from app.models import Warninglist

BASE = "https://raw.githubusercontent.com/MISP/misp-warninglists/main/lists/"
SOURCE = BASE + "{}/list.json"
SUPPRESS = ("rfc1918", "rfc5735", "rfc6598", "rfc3849", "rfc6761", "multicast", "ipv6-linklocal",
            "tranco10k", "public-dns-v4", "public-dns-v6")
SHARED = ("amazon-aws", "google-gcp", "microsoft-azure", "oracle-oci", "cloudflare", "akamai", "fastly")
REQUIRED = SUPPRESS + SHARED
MAX_AGE = timedelta(days=7)
SHARED_INFRA_CAP = 40


class WarninglistsUnavailable(RuntimeError):
    pass


@dataclass
class Lists:
    """In-memory matcher built from list contents."""
    names: dict[str, set[str]] = field(default_factory=dict)  # suppressed exact values
    networks: list[tuple] = field(default_factory=list)  # (network, list name, suppress?)

    @classmethod
    def build(cls, lists: dict[str, tuple[str, list[str]]]) -> "Lists":
        """``lists`` maps name -> (MISP type, entries)."""
        built = cls()
        for name, (kind, entries) in lists.items():
            suppress = name in SUPPRESS
            for entry in entries:
                entry = entry.strip().lower().rstrip(".")
                try:
                    network = ip_network(entry, strict=False)
                except ValueError:
                    if suppress:
                        built.names.setdefault(entry, set()).add(name)
                    continue
                built.networks.append((network, name, suppress))
        # Most specific first, so a /32 public resolver wins over the cloud range around it.
        built.networks.sort(key=lambda item: -item[0].prefixlen)
        return built

    def address(self, text: str) -> tuple[str | None, str | None]:
        """(suppressing list, shared-infrastructure list) for an IP address."""
        try:
            address = ip_address(text)
        except ValueError:
            return None, None
        shared = None
        for network, name, suppress in self.networks:
            if address.version == network.version and address in network:
                if suppress:
                    return name, None
                shared = shared or name
        return None, shared

    def check(self, kind: str, value: str) -> tuple[str | None, str | None]:
        """(suppressing list, shared list) for a canonical indicator."""
        if kind == "domain":
            names = self.names.get(value)
            return (sorted(names)[0] if names else None), None
        if kind == "ip":
            return self.address(value)
        if kind == "ip:port":
            return self.address(value.rpartition(":")[0].strip("[]"))
        if kind == "url":
            host = value.split("://", 1)[1].split("/", 1)[0]
            if host.startswith("["):
                return self.address(host[1:].split("]")[0])
            return self.address(host.rsplit(":", 1)[0])
        return None, None


_cache: tuple[float, Lists] | None = None
_CACHE_SECONDS = 600


async def current(db) -> Lists:
    """The stored lists. Raises WarninglistsUnavailable if any required list is missing or stale."""
    global _cache
    if _cache and time.monotonic() - _cache[0] < _CACHE_SECONDS:
        return _cache[1]
    rows = {row.name: row for row in await db.scalars(select(Warninglist).where(Warninglist.name.in_(REQUIRED)))}
    now = datetime.now(timezone.utc)
    missing = [name for name in REQUIRED if name not in rows]
    stale = [name for name, row in rows.items() if now - row.fetched_at > MAX_AGE]
    if missing or stale:
        raise WarninglistsUnavailable(
            "Indicators were not stored: MISP warninglists "
            + (f"missing ({', '.join(missing)})" if missing else f"older than {MAX_AGE.days} days ({', '.join(stale)})")
            + ". Run the MISP Warninglists feed first.")
    lists = Lists.build({name: (row.kind, row.entries) for name, row in rows.items()})
    _cache = (time.monotonic(), lists)
    return lists


def forget() -> None:
    global _cache
    _cache = None


async def refresh(url: str) -> dict:
    """Fetch every required list. Nothing is replaced unless all of them parse."""
    from app.db.session import AsyncSessionLocal
    from app.services.ingest.fetch import fetch, fetch_client

    if url != BASE:
        raise ValueError(f"MISP warninglists are fetched from {BASE}")
    fetched = {}
    async with fetch_client(timeout=60) as client:
        for name in REQUIRED:
            data = (await fetch(client, SOURCE.format(name), expect="json")).json()
            entries = data.get("list")
            if not isinstance(entries, list) or not entries or not all(isinstance(e, str) for e in entries):
                raise ValueError(f"Warninglist {name} has no usable entries")
            fetched[name] = dict(name=name, version=int(data.get("version") or 0),
                                 kind=str(data.get("type") or ""), entries=entries)
    async with AsyncSessionLocal() as db:
        for row in fetched.values():
            stmt = insert(Warninglist).values(row)
            await db.execute(stmt.on_conflict_do_update(index_elements=["name"], set_={
                "version": stmt.excluded.version, "kind": stmt.excluded.kind,
                "entries": stmt.excluded.entries, "fetched_at": datetime.now(timezone.utc)}))
        await db.commit()
    forget()
    return {"lists": len(fetched), "entries": sum(len(r["entries"]) for r in fetched.values())}
