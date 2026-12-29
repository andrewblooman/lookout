"""Read-time expiry and persistent analyst decisions shared by Lookout and SIEM."""
from datetime import datetime, timedelta, timezone
from sqlalchemy import select, func, case, literal
from sqlalchemy.dialects.postgresql import insert

from app.models.ioc import IOC, IOCReview, IOCSource
from app.schemas.ioc import IOCOut
from app.services.ioc_types import normalize_ioc_type

DAYS = {"ip": 30, "ip:port": 30, "url": 30, "domain": 90, "cidr": 30}
# Expiry runs from the last time a feed listed the indicator. Provider dates are the fallback
# for records stored before listings were tracked.
observed = func.coalesce(IOC.last_listed_at, IOC.last_seen, IOC.first_seen, IOC.created_at)
provider_observed = func.coalesce(IOC.last_seen, IOC.first_seen, IOC.created_at)
lifetime = case(DAYS, value=IOC.type, else_=365)
expiry = observed + lifetime * literal(timedelta(days=1))
fraction = func.greatest(0.0, func.extract("epoch", func.now() - observed) / (86400.0 * lifetime))
latest = select(IOCReview.decision).where(IOCReview.ioc_id == IOC.id).order_by(
    IOCReview.id.desc()).limit(1).correlate(IOC).scalar_subquery()
status = case((latest.in_(["allowlisted", "false_positive", "retired"]), latest),
              (expiry <= func.now(), "expired"), (fraction >= 0.75, "aging"), else_="active")
confidence = case((expiry <= func.now(), 0), else_=func.round(IOC.confidence * (1.0 - fraction * 0.5)))
columns = (IOC, status, expiry, confidence)


def provider(name):
    return "URLhaus" if name in {"urlhaus", "urlhaus_api", "urlhaus_urls"} else name


async def present(db, rows):
    if not rows:
        return []
    sources = {ioc.id: {provider(ioc.source)} if ioc.source else set() for ioc, *_ in rows}
    context = {ioc.id: {name: set() for name in ("threat_types", "families", "actors", "campaigns")} for ioc, *_ in rows}
    for source in await db.scalars(select(IOCSource).where(IOCSource.ioc_id.in_(list(sources)))):
        sources[source.ioc_id].add(source.provider)
        found = context[source.ioc_id]
        found["threat_types"].update([source.threat_type] if source.threat_type else [])
        for name in ("families", "actors", "campaigns"):
            found[name].update(getattr(source, name) or [])
    items = []
    for ioc, state, expires, score in rows:
        out = IOCOut.model_validate(ioc)
        out.type = normalize_ioc_type(ioc.type)
        out.status, out.expires_at = state, expires
        out.effective_confidence = int(score) if state in ("aging", "active") else 0
        out.sources = sorted(sources[ioc.id])
        for name, values in context[ioc.id].items():
            setattr(out, name, sorted(values))
        items.append(out)
    return items


def parse_timestamp(value):
    """Provider dates are UTC unless marked otherwise. Unusable values become None."""
    try:
        dt = datetime.fromisoformat(value.strip().replace(" UTC", "+00:00"))
    except (AttributeError, ValueError):
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def merge_sightings(rows):
    """One row per indicator: full date range, other fields from the newest sighting."""
    merged = {}
    for row in rows:
        row = dict(row, first_seen=row.get("first_seen"), last_seen=row.get("last_seen"))
        key = row["type"], row["value"]
        if other := merged.get(key):
            old, new = (r["last_seen"] or r["first_seen"] for r in (other, row))
            dates = [d for r in (other, row) for d in (r["first_seen"], r["last_seen"]) if d]
            newest = other if old and (not new or new < old) else row
            row = dict(newest, first_seen=min(dates, default=None), last_seen=max(dates, default=None))
        merged[key] = row
    return merged


async def store_indicators(db, rows):
    """Qualify rows, then store them. Keep original attribution and track later providers on conflicts.

    Every value passes ``indicators.quality.qualify``. If the warninglists cannot be loaded this
    raises, and the caller's transaction stores nothing.
    """
    from app.services.indicators import warninglists
    from app.services.indicators.quality import CONTEXT_FIELDS, RunStats, current_stats, qualify

    if not rows:
        return 0
    if len({r["source"] for r in rows}) > 1:
        raise ValueError("Batch must contain one provider")
    stats = current_stats.get() or RunStats()
    rows = qualify(rows, await warninglists.current(db), stats)
    if not rows:
        return 0
    by_key = merge_sightings(rows)
    stmt = insert(IOC).values([{**{k: v for k, v in row.items() if k not in CONTEXT_FIELDS},
                                "network": row["value"] if row["type"] == "cidr" else None,
                                "last_listed_at": func.now()}
                               for row in by_key.values()])
    incoming = stmt.excluded
    same = IOC.source.is_not_distinct_from(incoming.source)
    newer = func.coalesce(incoming.last_seen, incoming.first_seen, incoming.created_at) >= provider_observed
    stmt = stmt.on_conflict_do_update(
        constraint="uq_ioc_type_value",
        set_={
            "source": func.coalesce(IOC.source, incoming.source),
            "first_seen": func.least(IOC.first_seen, incoming.first_seen, IOC.last_seen, incoming.last_seen),
            "last_seen": func.greatest(IOC.last_seen, incoming.last_seen, IOC.first_seen, incoming.first_seen),
            "confidence": case((same & newer, incoming.confidence), else_=IOC.confidence),
            "tags": case((same & newer, incoming.tags), else_=IOC.tags),
            "last_listed_at": func.now(),
        }).returning(IOC.id, IOC.type, IOC.value)
    records = []
    for uid, kind, value in await db.execute(stmt):
        row = by_key[kind, value]
        records.append(dict(ioc_id=uid, provider=provider(row["source"]), confidence=row["confidence"],
                            **{name: row[name] for name in CONTEXT_FIELDS}))
    evidence = insert(IOCSource).values(records)
    await db.execute(evidence.on_conflict_do_update(
        index_elements=["ioc_id", "provider"],
        set_={"last_recorded": func.now(), "confidence": evidence.excluded.confidence,
              **{name: getattr(evidence.excluded, name) for name in CONTEXT_FIELDS}}))
    return len(records)
