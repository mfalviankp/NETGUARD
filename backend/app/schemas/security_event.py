from datetime import datetime, timezone
from typing import Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    IPvAnyAddress,
    field_serializer,
)


Severity = Literal[
    "critical",
    "high",
    "medium",
    "low",
    "info",
]


class SecurityEventCreate(BaseModel):

    title: str = Field(
        min_length=1,
        max_length=255,
    )

    description: str | None = Field(
        default=None,
        max_length=4000,
    )

    event_type: str = Field(
        min_length=1,
        max_length=100,
    )

    severity: Severity

    source_ip: IPvAnyAddress | None = None

    destination_ip: IPvAnyAddress | None = None

    source_port: int | None = Field(
        default=None,
        ge=0,
        le=65535,
    )

    destination_port: int | None = Field(
        default=None,
        ge=0,
        le=65535,
    )

    protocol: str | None = Field(
        default=None,
        max_length=20,
    )

    signature_id: int | None = Field(
        default=None,
        ge=0,
    )

    signature: str | None = Field(
        default=None,
        max_length=255,
    )


class SecurityEventResponse(BaseModel):

    model_config = ConfigDict(
        from_attributes=True
    )

    id: int

    title: str

    description: str | None

    event_type: str

    severity: Severity

    source_ip: str | None

    destination_ip: str | None

    source_port: int | None

    destination_port: int | None

    protocol: str | None

    signature_id: int | None

    signature: str | None

    source: str

    status: str

    risk_score: int | None

    detected_at: datetime

    created_at: datetime

    @field_serializer("detected_at", "created_at")
    def serialize_datetime(
        self,
        value: datetime,
    ) -> str:

        if value.tzinfo is None:
            value = value.replace(
                tzinfo=timezone.utc
            )

        return value.isoformat()