import uuid
from datetime import date, datetime
from pydantic import BaseModel


class CampaignBase(BaseModel):
    name: str
    actor_id: uuid.UUID | None = None
    status: str = "active"
    campaign_type: str | None = None
    target_sectors: list[str] = []
    target_regions: list[str] = []
    affected_organizations: list[str] = []
    start_date: datetime | None = None
    end_date: datetime | None = None
    description: str | None = None
    source: str | None = None


class CampaignCreate(CampaignBase):
    pass


class CampaignOut(CampaignBase):
    report_title: str | None = None
    indicator_count: int | None = None
    technique_count: int = 0
    actors: list[str] = []
    malware: list[str] = []
    last_activity: datetime | None = None
    model_config = {"from_attributes": True}
    id: uuid.UUID
    created_at: datetime


class CampaignList(BaseModel):
    total: int
    sparse: int = 0  # Matching entries with no detail beyond a title and link
    items: list[CampaignOut]


class CampaignMonth(BaseModel):
    month: date
    count: int
