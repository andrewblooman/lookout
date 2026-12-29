import uuid
from datetime import datetime
from pydantic import BaseModel, Field, field_validator

from app.services.ingest.registry import FEED_TYPES

MAX_INTERVAL_HOURS = 24 * 30


class FeedCreate(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    feed_type: str
    url: str = Field(min_length=1, max_length=2000)
    api_token: str | None = Field(default=None, max_length=1000)
    enabled: bool = True
    poll_interval_hours: int = Field(default=6, ge=1, le=MAX_INTERVAL_HOURS)

    @field_validator("feed_type")
    @classmethod
    def known_type(cls, value: str) -> str:
        if value not in FEED_TYPES:
            raise ValueError(f"Unknown feed type. Expected one of: {', '.join(sorted(FEED_TYPES))}")
        return value


class FeedUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    url: str | None = Field(default=None, min_length=1, max_length=2000)
    api_token: str | None = Field(default=None, max_length=1000)
    enabled: bool | None = None
    poll_interval_hours: int | None = Field(default=None, ge=1, le=MAX_INTERVAL_HOURS)


class FeedOut(BaseModel):
    model_config = {"from_attributes": True}
    id: uuid.UUID
    name: str
    feed_type: str
    url: str
    has_token: bool
    enabled: bool
    poll_interval_hours: int
    last_ingested_at: datetime | None
    last_error: str | None
    last_run_stats: dict | None = None
    licence: str = "denied"
    created_at: datetime


class FeedList(BaseModel):
    total: int
    items: list[FeedOut]


class FeedTypeOut(BaseModel):
    feed_type: str
    label: str
    token: str | None
    urls: list[str]
    hosts: list[str]
    licence: str
    licence_note: str
    licence_terms: str
    licence_checked: str
    min_interval_hours: int
