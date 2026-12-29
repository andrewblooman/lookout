"""Separate ASGI application with no scheduler, management routes or feed secrets."""
import os
import secrets
from typing import Literal

from fastapi import Depends, FastAPI, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.readonly import get_readonly_db as get_db
from app.models import CVE, IOC
from app.models.cve import CVEContext
from app.schemas.ioc import IOCList
from app.services.lifecycle import columns, confidence, status, present
from app.services.ioc_types import equivalent_ioc_types


def authenticate(auth: HTTPAuthorizationCredentials | None = Depends(HTTPBearer(auto_error=False))):
    key = os.getenv("LOOKOUT_SIEM_KEY", "")
    if len(key) < 32:
        raise HTTPException(503, "SIEM key not configured")
    if not auth or not secrets.compare_digest(auth.credentials.encode(), key.encode()):
        raise HTTPException(401, "Invalid bearer token", headers={"WWW-Authenticate": "Bearer"})


app = FastAPI(title="Lookout SIEM", version="1.0", dependencies=[Depends(authenticate)])


class IndicatorQuery(BaseModel):
    type: Literal["ip", "ip:port", "domain", "url", "hash-md5", "hash-sha1", "hash-sha256"]
    values: list[str] = Field(min_length=1, max_length=100)
    min_confidence: int = Field(default=0, ge=0, le=100)
    include_expired: bool = False


@app.post("/api/v1/iocs/lookup", response_model=IOCList)
async def lookup(query: IndicatorQuery, db: AsyncSession = Depends(get_db)):
    """Exact string lookup. Only matching indicators are returned."""
    if any(not value.strip() or len(value) > 4096 for value in query.values):
        raise HTTPException(422, "Expected non-empty values up to 4096 characters")
    await db.execute(text("SET TRANSACTION READ ONLY"))
    rows = await db.execute(select(*columns).where(
        IOC.type.in_(equivalent_ioc_types(query.type)), IOC.value.in_(query.values),
        status.in_(["active", "aging", "expired"] if query.include_expired else ["active", "aging"]), confidence >= query.min_confidence,
    ).order_by(IOC.value))
    items = await present(db, rows.all())
    return IOCList(total=len(items), items=items)


@app.get("/api/v1/cves/{identifier}")
async def vulnerability(identifier: str, db: AsyncSession = Depends(get_db)):
    """Return a local CVE by its public CVE identifier."""
    await db.execute(text("SET TRANSACTION READ ONLY"))
    row = (await db.execute(select(CVE, CVEContext).outerjoin(CVEContext)
                            .where(CVE.cve_id == identifier.upper()))).first()
    if not row:
        raise HTTPException(404, "CVE not found")
    cve, context = row
    return {"cve_id": cve.cve_id, "severity": cve.severity, "cvss_score": cve.cvss_score,
            "kev_status": cve.kev_status, "updated_at": cve.updated_at,
            "epss": context.epss if context else None, "score_date": context.score_date if context else None,
            "packages": context.packages if context else None,
            "osv_checked": context.osv_checked if context else None}
