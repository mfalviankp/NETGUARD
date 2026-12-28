from datetime import datetime, timezone

from typing import Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    field_serializer,
)

from app.schemas.incident import IncidentStatus


TransitionType = Literal[
    "triage",
    "return_to_open",
    "resolve",
    "dismiss",
    "reopen",
]


def serialize_utc(
    value: datetime | None,
) -> str | None:

    if value is None:

        return None

    if value.tzinfo is None:

        value = value.replace(
            tzinfo=timezone.utc,
        )

    return value.astimezone(
        timezone.utc,
    ).isoformat()


class IncidentTransitionOption(BaseModel):

    target_status: IncidentStatus

    reason_required: bool


class IncidentLifecycleResponse(BaseModel):

    incident_id: int

    status: IncidentStatus

    allowed_transitions: list[
        IncidentTransitionOption
    ]

    updated_at: datetime

    resolved_at: datetime | None

    @field_serializer(
        "updated_at",
        "resolved_at",
    )
    def serialize_datetime(
        self,
        value: datetime | None,
    ):

        return serialize_utc(value)


class IncidentStatusHistoryItem(BaseModel):

    model_config = ConfigDict(
        from_attributes=True,
    )

    id: int

    incident_id: int

    from_status: IncidentStatus

    to_status: IncidentStatus

    transition_type: TransitionType

    reason: str | None

    actor: str

    created_at: datetime

    @field_serializer("created_at")
    def serialize_created_at(
        self,
        value: datetime,
    ):

        return serialize_utc(value)


class IncidentStatusHistoryPage(BaseModel):

    total: int

    offset: int

    limit: int

    items: list[
        IncidentStatusHistoryItem
    ]
