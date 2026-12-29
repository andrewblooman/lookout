import uuid
from datetime import datetime
from sqlalchemy import String, DateTime, Integer, func, ForeignKey, ARRAY, Index, UniqueConstraint
from sqlalchemy.dialects.postgresql import CIDR
from sqlalchemy.orm import Mapped, mapped_column
from app.db.base import Base


class IOC(Base):
    __tablename__ = "iocs"
    __table_args__ = (
        UniqueConstraint("type", "value", name="uq_ioc_type_value"),
        # Containment search (network >>= address) for netblock indicators.
        Index("ix_iocs_network", "network", postgresql_using="gist", postgresql_ops={"network": "inet_ops"}),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    type: Mapped[str] = mapped_column(String, nullable=False)
    value: Mapped[str] = mapped_column(String, nullable=False, index=True)
    # The trigram index on value (ix_iocs_value_trgm) is created in app/db/search_index.py.
    confidence: Mapped[int] = mapped_column(Integer, default=50)
    first_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # When a feed run last listed this indicator. Expiry counts from here, so an indicator that
    # drops off its lists, or whose feed keeps failing, ages out.
    last_listed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    actor_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("actors.id"), nullable=True)
    campaign_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("campaigns.id"), nullable=True)
    source: Mapped[str | None] = mapped_column(String, nullable=True)
    tags: Mapped[list[str]] = mapped_column(ARRAY(String), default=list)
    # Set only for type "cidr": the same value as a network, so lookups can test containment.
    network: Mapped[str | None] = mapped_column(CIDR, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class IOCSource(Base):
    __tablename__ = "ioc_sources"
    ioc_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("iocs.id", ondelete="CASCADE"), primary_key=True)
    provider: Mapped[str] = mapped_column(primary_key=True)
    first_recorded: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    last_recorded: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    confidence: Mapped[int]
    # Structured context as this provider published it.
    threat_type: Mapped[str | None] = mapped_column(String, nullable=True)
    families: Mapped[list[str]] = mapped_column(ARRAY(String), default=list, server_default="{}")
    actors: Mapped[list[str]] = mapped_column(ARRAY(String), default=list, server_default="{}")
    campaigns: Mapped[list[str]] = mapped_column(ARRAY(String), default=list, server_default="{}")


class IOCReview(Base):
    __tablename__ = "ioc_reviews"
    id: Mapped[int] = mapped_column(primary_key=True)
    ioc_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("iocs.id", ondelete="CASCADE"), index=True)
    decision: Mapped[str]
    reason: Mapped[str]
    reviewer: Mapped[str | None] = mapped_column(String, nullable=True)
    recorded: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
