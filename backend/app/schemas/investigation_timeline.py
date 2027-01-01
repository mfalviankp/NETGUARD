from datetime import datetime, timezone

from typing import Any, Literal

from pydantic import (
    AwareDatetime,
    BaseModel,
    field_serializer,
)


TimelineKind = Literal[
    "security_event",
    "correlation_snapshot",
    "incident_recommendation",
    "incident_created",
    "status_transition",
    "response_action",
    "investigation_note",
]


TimelineOrder = Literal[
    "asc",
    "desc",
]


class IncidentTimelineEntry(BaseModel):

    entry_id: str

    kind: TimelineKind

    occurred_at: AwareDatetime

    recorded_at: AwareDatetime

    title: str

    description: str | None

    source: str

    details: dict[str, Any]

    @field_serializer(
        "occurred_at",
        "recorded_at",
    )
    def serialize_timestamp(
        self,
        value: datetime,
    ) -> str:

        return value.astimezone(
            timezone.utc
        ).isoformat()


class IncidentTimelinePage(BaseModel):

    incident_id: int

    order: TimelineOrder

    kind: TimelineKind | None

    total: int

    offset: int

    limit: int

    items: list[
        IncidentTimelineEntry
    ]