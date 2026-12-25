from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel, field_serializer

from app.detection.anomaly_event_generator import (
    AnomalyFinding,
)


TrafficSource = Literal[
    "manual_test",
    "synthetic_pcap",
]


def serialize_utc(value: datetime) -> str:

    if value.tzinfo is None:

        value = value.replace(
            tzinfo=timezone.utc
        )

    return value.astimezone(
        timezone.utc
    ).isoformat()


class AnomalyHistoryItem(BaseModel):

    security_event_id: int

    fingerprint: str

    title: str

    description: str | None

    severity: str

    status: str

    source: str

    source_ip: str | None

    traffic_source: str

    window_start: datetime

    window_end: datetime

    baseline_sample_count: int

    findings: list[AnomalyFinding]

    detected_at: datetime

    imported_at: datetime

    @field_serializer(
        "window_start",
        "window_end",
        "detected_at",
        "imported_at",
    )
    def serialize_datetime(
        self,
        value: datetime,
    ) -> str:

        return serialize_utc(value)


class AnomalyHistoryPage(BaseModel):

    total: int

    offset: int

    limit: int

    items: list[AnomalyHistoryItem]


class AnomalyHistorySummary(BaseModel):

    total_anomalies: int

    affected_source_ips: int

    traffic_source_counts: dict[str, int]

    latest_detected_at: datetime | None

    @field_serializer("latest_detected_at")
    def serialize_latest(
        self,
        value: datetime | None,
    ) -> str | None:

        if value is None:

            return None

        return serialize_utc(value)
