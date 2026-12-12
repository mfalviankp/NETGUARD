from datetime import datetime, timezone

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    IPvAnyAddress,
    field_serializer,
)


class AssetCreate(BaseModel):

    ip_address: IPvAnyAddress

    mac_address: str | None = Field(
        default=None,
        pattern=r"^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$",
    )

    hostname: str | None = Field(
        default=None,
        max_length=255,
    )

    vendor: str | None = Field(
        default=None,
        max_length=150,
    )

    device_type: str = Field(
        default="unknown",
        min_length=1,
        max_length=50,
    )


class AssetResponse(BaseModel):

    model_config = ConfigDict(
        from_attributes=True
    )

    id: int

    ip_address: str

    mac_address: str | None

    hostname: str | None

    vendor: str | None

    device_type: str

    status: str

    risk_score: int | None

    source: str

    first_seen: datetime

    last_seen: datetime | None

    @field_serializer("first_seen", "last_seen")
    def serialize_datetime(
        self,
        value: datetime | None,
    ) -> str | None:

        if value is None:
            return None

        if value.tzinfo is None:
            value = value.replace(
                tzinfo=timezone.utc
            )

        return value.isoformat()