import uuid
from datetime import datetime
from pydantic import BaseModel


class ActorBase(BaseModel):
    name: str
    aliases: list[str] = []
    origin_country: str | None = None
    motivation: str | None = None
    description: str | None = None
    mitre_group_id: str | None = None
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    source: str | None = None


class ActorCreate(ActorBase):
    pass


class ActorOut(ActorBase):
    model_config = {"from_attributes": True}
    id: uuid.UUID
    created_at: datetime


class ActorArticle(BaseModel):
    title: str
    url: str
    source_name: str | None = None
    published_at: datetime


class TopActor(ActorOut):
    mentions: int = 0
    article: ActorArticle | None = None
    crowdstrike_name: str | None = None
    apt_number: int | None = None


class TopActors(BaseModel):
    days: int
    items: list[TopActor]


class ActorList(BaseModel):
    total: int
    sparse: int = 0  # matching records with only a name or a reference
    letters: dict[str, int] = {}  # matching records by first letter, "#" for the rest
    items: list[ActorOut]
