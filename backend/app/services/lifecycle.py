"""Read-time expiry and persistent analyst decisions shared by Lookout and SIEM."""
from datetime import timedelta
from sqlalchemy import select, func, case, literal
from sqlalchemy.dialects.postgresql import insert

from app.models.ioc import IOC, IOCReview, IOCSource
from app.schemas.ioc import IOCOut
from app.services.ioc_types import normalize_ioc_type

DAYS = {"ip": 30, "ip:port": 30, "url": 30, "domain": 90}
observed = func.coalesce(IOC.last_seen, IOC.first_seen, IOC.created_at)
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
    for source in await db.scalars(select(IOCSource).where(IOCSource.ioc_id.in_(list(sources)))):
        sources[source.ioc_id].add(source.provider)
    items = []
    for ioc, state, expires, score in rows:
        out = IOCOut.model_validate(ioc)
        out.type = normalize_ioc_type(ioc.type)
        out.status, out.expires_at = state, expires
        out.effective_confidence = int(score) if state in ("aging", "active") else 0
        out.sources = sorted(sources[ioc.id])
        items.append(out)
    return items


async def store_indicators(db, rows):
    """Keep original attribution and track later providers even on conflicts."""
    if not rows:
        return 0
    by_key = {(r["type"], r["value"]): r for r in rows}
    if len({r["source"] for r in rows}) > 1:
        raise ValueError("Batch must contain one provider")
    stmt = insert(IOC).values(list(by_key.values()))
    incoming = stmt.excluded
    same = IOC.source.is_not_distinct_from(incoming.source)
    newer = func.coalesce(incoming.last_seen, incoming.first_seen, incoming.created_at) >= observed
    stmt = stmt.on_conflict_do_update(
        constraint="uq_ioc_type_value",
        set_={
            "source": func.coalesce(IOC.source, incoming.source),
            "first_seen": func.least(IOC.first_seen, incoming.first_seen, IOC.last_seen, incoming.last_seen),
            "last_seen": func.greatest(IOC.last_seen, incoming.last_seen,
                                       case((incoming.first_seen > observed, incoming.first_seen))),
            "confidence": case((same & newer, incoming.confidence), else_=IOC.confidence),
            "tags": case((same & newer, incoming.tags), else_=IOC.tags),
        }).returning(IOC.id, IOC.type, IOC.value)
    records = []
    for uid, kind, value in await db.execute(stmt):
        row = by_key[kind, value]
        records.append(dict(ioc_id=uid, provider=provider(row["source"]), confidence=row["confidence"]))
    evidence = insert(IOCSource).values(records)
    await db.execute(evidence.on_conflict_do_update(
        index_elements=["ioc_id", "provider"],
        set_={"last_recorded": func.now(), "confidence": evidence.excluded.confidence}))
    return len(records)
