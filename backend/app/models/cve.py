from sqlalchemy.dialects.postgresql import JSONB
import uuid
from datetime import datetime, date
from sqlalchemy import ForeignKey, String, DateTime, Float, Boolean, Date, func, ARRAY
from sqlalchemy.orm import Mapped, mapped_column
from app.db.base import Base


class CVE(Base):
    __tablename__ = "cves"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    cve_id: Mapped[str] = mapped_column(String, unique=True, nullable=False, index=True)
    description: Mapped[str | None] = mapped_column(String, nullable=True)
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    cvss_vector: Mapped[str | None] = mapped_column(String, nullable=True)
    severity: Mapped[str | None] = mapped_column(String, nullable=True)
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    kev_status: Mapped[bool] = mapped_column(Boolean, default=False)
    kev_due_date: Mapped[date | None] = mapped_column(Date, nullable=True)
    affected_products: Mapped[list[str]] = mapped_column(ARRAY(String), default=list)
    exploit_maturity: Mapped[str] = mapped_column(String, default="none")
    source: Mapped[str | None] = mapped_column(String, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class CVEContext(Base):
    __tablename__ = "cve_context"

    cve_id: Mapped[str] = mapped_column(ForeignKey("cves.cve_id", ondelete="CASCADE"), primary_key=True)
    epss: Mapped[float | None]
    percentile: Mapped[float | None]
    score_date: Mapped[date | None]
    osv_checked: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    osv_found: Mapped[bool | None]
    packages: Mapped[list[str] | None] = mapped_column(ARRAY(String))
    terms: Mapped[list[str] | None] = mapped_column(ARRAY(String))


class Organisation(Base):
    __tablename__ = "organisation"

    id: Mapped[int] = mapped_column(primary_key=True)
    technologies: Mapped[list[str]] = mapped_column(ARRAY(String))


class OrganisationDetails(Base):
    __tablename__ = "organisation_details"

    id: Mapped[int] = mapped_column(primary_key=True)
    details: Mapped[dict] = mapped_column(JSONB)
