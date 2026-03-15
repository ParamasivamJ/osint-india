# shared/schemas/events.py
from __future__ import annotations
from pydantic import BaseModel, Field
from typing import Dict, List, Optional
from datetime import datetime

class RawPost(BaseModel):
    id: str
    source: str                       # rss, twitter, reddit, telegram, etc.
    url: Optional[str] = None
    text: Optional[str] = None        # main body or content
    created_at: datetime
    meta: Dict = Field(default_factory=dict)
    lang: Optional[str] = None
    geo_hint: Optional[str] = None

    # Optional fields for feeds that have structured titles/descriptions
    title: Optional[str] = None
    description: Optional[str] = None


class EnrichedPost(RawPost):
    score: float = 0.0                # heuristic relevance (Phase 1)
    tags: List[str] = Field(default_factory=list)

    # Threat enrichment
    threat_score: float = 0.0
    matched_keywords: Dict[str, List[str]] = Field(default_factory=dict)
    threat_categories: List[str] = Field(default_factory=list)
    is_threat: bool = False


class AlertMessage(BaseModel):
    event_id: str
    title: str
    message: str
    score: float
    url: Optional[str] = None
    ts: datetime = Field(default_factory=datetime.utcnow)
