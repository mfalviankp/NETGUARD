from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel, field_serializer


RiskLevel = Literal[
    "info", "low", "medium", "high", "critical"
]

RecommendationType = Literal[
    "lab_review", "incident_review"
]


def serialize_utc(value: datetime) -> str:

    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)

    return value.astimezone(timezone.utc).isoformat()


class CorrelationHistoryItem(BaseModel):

    snapshot_id: str
    fingerprint: str
    source: str
    dataset_key: str
    assessment_scope: str
    source_ip: str
    window_start: datetime
    window_end: datetime
    event_count: int
    event_types: list[str]
    risk_score: int
    risk_level: RiskLevel
    created_at: datetime
    is_latest_saved: bool

    @field_serializer(
        "window_start",
        "window_end",
        "created_at",
    )
    def serialize_datetime(self, value: datetime) -> str:

        return serialize_utc(value)


class CorrelationHistoryPage(BaseModel):

    total: int
    offset: int
    limit: int
    latest_only: bool
    items: list[CorrelationHistoryItem]


class RecommendationHistoryItem(BaseModel):

    correlation_snapshot_id: str
    recommendation_id: str
    recommendation_type: RecommendationType
    review_status: str
    source: str
    source_ip: str
    risk_score: int
    risk_level: RiskLevel
    is_test_data: bool
    created_at: datetime
    is_latest_saved: bool
    linked_incident_id: int | None = None
    linked_snapshot_id: str | None = None
    details: dict

    @field_serializer("created_at")
    def serialize_created_at(self, value: datetime) -> str:

        return serialize_utc(value)


class RecommendationHistoryPage(BaseModel):

    total: int
    offset: int
    limit: int
    latest_only: bool
    items: list[RecommendationHistoryItem]


class CorrelationGroupDetail(CorrelationHistoryItem):

    details: dict

    recommendation: RecommendationHistoryItem | None


class CorrelationSummary(BaseModel):

    total_groups: int
    total_snapshots: int
    historical_snapshots: int
    latest_risk_level_counts: dict[str, int]
    total_recommendation_snapshots: int
    latest_recommendations: int
    latest_lab_recommendations: int
    latest_analyst_recommendations: int
    latest_pending_reviews: int
