from datetime import datetime
from typing import Any
from pydantic import BaseModel


class GraphNode(BaseModel):
    id: str
    type: str  # "actor" | "campaign" | "ioc"
    label: str
    meta: dict[str, Any] = {}


class GraphEdge(BaseModel):
    evidence: str
    observed_at: datetime | None
    confidence: int | None
    source: str
    target: str
    type: str


class GraphData(BaseModel):
    truncated: bool = False
    nodes: list[GraphNode]
    edges: list[GraphEdge]
