import uuid
from datetime import datetime

from sqlalchemy import DateTime, func
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class EntityEvidence(Base):
    __tablename__ = "entity_evidence"

    entity_id: Mapped[uuid.UUID] = mapped_column(primary_key=True)
    kind: Mapped[str]
    external_id: Mapped[str | None] = mapped_column(index=True)
    details: Mapped[dict] = mapped_column(JSONB)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )
