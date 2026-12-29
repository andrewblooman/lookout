from app.services.relevance import assess_cve, cve_rank
import uuid
from fastapi import APIRouter, Depends, Query, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, or_

from app.core.auth import require
from app.db.session import get_db
from app.models import CVE
from app.models.cve import CVEContext
from app.api.v1.organisation import profile
from app.schemas.cve import Context
from app.schemas.cve import CVEOut, CVEList

router = APIRouter(prefix="/cves", tags=["cves"])


def present(cve, context, organisation):
    result = CVEOut.model_validate(cve)
    if context:
        result.context = Context.model_validate(context)
    assess_cve(result, context, organisation)
    return result


@router.get("", response_model=CVEList)
async def list_cves(
    skip: int = Query(0, ge=0),
    limit: int = Query(20, ge=1, le=100),
    relevant: bool = False,
    sort_epss: bool = False,
    severity: str | None = None,
    kev: bool | None = None,
    min_cvss: float = Query(0.0, ge=0.0, le=10.0),
    q: str | None = None,
    db: AsyncSession = Depends(get_db),
):
    organisation = await profile(db)
    query = select(CVE, CVEContext).outerjoin(CVEContext)
    if relevant:
        condition, score = cve_rank(organisation, CVE, CVEContext)
        query = query.where(condition)
    if severity:
        query = query.where(CVE.severity == severity)
    if kev is not None:
        query = query.where(CVE.kev_status == kev)
    if min_cvss > 0:
        query = query.where(CVE.cvss_score >= min_cvss)
    if q:
        query = query.where(or_(CVE.cve_id.ilike(f"%{q}%"), CVE.description.ilike(f"%{q}%")))

    query = query.add_columns(func.count().over())
    if relevant and not sort_epss:
        query = query.order_by(score.desc(), CVE.published_at.desc().nullslast())
    if sort_epss:
        query = query.order_by(CVEContext.epss.desc().nullslast())
    result = await db.execute(query.offset(skip).limit(limit).order_by(CVE.cvss_score.desc().nullslast(), CVE.published_at.desc(), CVE.cve_id))
    rows = result.all()
    total = rows[0][2] if rows else 0
    if not rows and skip:
        total = await db.scalar(select(func.count()).select_from(query.order_by(None).subquery()))
    return CVEList(total=total, items=[present(c, ctx, organisation) for c, ctx, _ in rows])


@router.get("/{cve_db_id}", response_model=CVEOut)
async def get_cve(cve_db_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(CVE).where(CVE.id == cve_db_id))
    cve = result.scalar_one_or_none()
    if not cve:
        raise HTTPException(status_code=404, detail="CVE not found")
    return present(cve, await db.get(CVEContext, cve.cve_id), await profile(db))


@router.post("/{cve_db_id}/osv", status_code=204, dependencies=[Depends(require("analyst"))])
async def check_osv(cve_db_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    from datetime import datetime, timedelta, timezone
    import httpx
    from app.services.ingest.fetch import fetch_client
    from app.services.ingest.context import lookup_osv

    cve = await db.get(CVE, cve_db_id)
    if not cve:
        raise HTTPException(status_code=404, detail="CVE not found")
    context = await db.get(CVEContext, cve.cve_id)
    if context and context.osv_checked and context.osv_checked > datetime.now(timezone.utc) - timedelta(hours=1):
        return
    try:
        async with fetch_client(timeout=15) as client:
            await lookup_osv(client, cve.cve_id)
    except (httpx.HTTPError, ValueError) as exc:
        raise HTTPException(status_code=502, detail="OSV lookup failed") from exc
