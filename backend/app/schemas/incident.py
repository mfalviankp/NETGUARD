from datetime import datetime, timezone
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress, field_serializer, field_validator

from app.schemas.security_event import Severity

IncidentStatus = Literal["open", "investigating", "resolved", "false_positive"]
EventId = Annotated[int, Field(gt=0)]


class IncidentCreate(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    title: str = Field(min_length=1, max_length=255)
    description: str | None = Field(default=None, max_length=4000)
    severity: Severity
    risk_score: int = Field(default=0, ge=0, le=100)
    source_ip: IPvAnyAddress | None = None
    destination_ip: IPvAnyAddress | None = None
    event_ids: list[EventId] = Field(default_factory=list, max_length=500)

    @field_validator("event_ids")
    @classmethod
    def unique_event_ids(cls, value: list[int]) -> list[int]:
        if len(value) != len(set(value)):
            raise ValueError("event_ids must not contain duplicates")
        return value


class IncidentStatusUpdate(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        str_strip_whitespace=True,
    )

    status: IncidentStatus

    expected_status: IncidentStatus | None = None

    reason: str | None = Field(
        default=None,
        max_length=1000,
    )


class IncidentResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    title: str
    description: str | None
    severity: Severity
    status: IncidentStatus
    risk_score: int
    source_ip: str | None
    destination_ip: str | None
    event_ids: list[int]
    created_at: datetime
    updated_at: datetime
    resolved_at: datetime | None

    @field_serializer("created_at", "updated_at", "resolved_at")
    def serialize_datetime(self, value: datetime | None) -> str | None:
        if value is None:
            return None
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.isoformat()
