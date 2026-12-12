from datetime import datetime, timezone
from typing import Literal

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    IPvAnyAddress,
    computed_field,
    field_serializer,
    model_validator,
)


Protocol = Literal[
    "TCP",
    "UDP",
    "ICMP",
    "ICMPV6",
    "OTHER",
]


class TrafficFlowCreate(BaseModel):

    source_ip: IPvAnyAddress

    destination_ip: IPvAnyAddress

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

    protocol: Protocol

    bytes_count: int = Field(
        ge=0,
        le=1_000_000_000_000,
    )

    packets_count: int = Field(
        ge=0,
        le=1_000_000_000_000,
    )

    started_at: AwareDatetime

    ended_at: AwareDatetime

    @model_validator(mode="after")
    def validate_flow(self):

        if self.ended_at < self.started_at:
            raise ValueError(
                "ended_at must not be before started_at"
            )

        if self.protocol in ("ICMP", "ICMPV6"):

            if (
                self.source_port is not None
                or self.destination_port is not None
            ):
                raise ValueError(
                    "ICMP flows must not contain ports"
                )

        if self.bytes_count > 0 and self.packets_count == 0:
            raise ValueError(
                "Non-empty traffic must contain packets"
            )

        return self


class TrafficFlowResponse(BaseModel):

    model_config = ConfigDict(
        from_attributes=True
    )

    id: int

    source_ip: str

    destination_ip: str

    source_port: int | None

    destination_port: int | None

    protocol: Protocol

    bytes_count: int

    packets_count: int

    started_at: datetime

    ended_at: datetime

    source: str

    created_at: datetime

    @computed_field
    @property
    def duration_seconds(self) -> float:

        duration = (
            self.ended_at - self.started_at
        ).total_seconds()

        return duration

    @computed_field
    @property
    def throughput_mbps(self) -> float | None:

        if self.duration_seconds <= 0:
            return None

        throughput = (
            self.bytes_count * 8
        ) / (
            self.duration_seconds * 1_000_000
        )

        return round(throughput, 6)

    @field_serializer(
        "started_at",
        "ended_at",
        "created_at",
    )
    def serialize_datetime(
        self,
        value: datetime,
    ) -> str:

        if value.tzinfo is None:
            value = value.replace(
                tzinfo=timezone.utc
            )

        return value.isoformat()