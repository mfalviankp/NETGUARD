from datetime import timezone
from typing import Literal

from pydantic import (
    AwareDatetime,
    BaseModel,
    Field,
    model_validator,
)


CorrelationSource = Literal[
    "manual_test",
    "synthetic_pcap",
    "suricata_eve_offline",
    "behavioral_anomaly_offline",
]


class CorrelationAnalysisRequest(BaseModel):

    start_at: AwareDatetime

    end_at: AwareDatetime

    source: CorrelationSource | None = None

    window_seconds: int = Field(
        default=300,
        ge=60,
        le=3600,
    )

    min_events: int = Field(
        default=2,
        ge=2,
        le=100,
    )

    persist: bool = False

    @model_validator(mode="after")
    def validate_analysis_range(self):

        self.start_at = self.start_at.astimezone(
            timezone.utc
        )

        self.end_at = self.end_at.astimezone(
            timezone.utc
        )

        if self.end_at <= self.start_at:

            raise ValueError(
                "End time must be after start time"
            )

        for timestamp in (
            self.start_at,
            self.end_at,
        ):

            if (
                timestamp.microsecond != 0
                or int(timestamp.timestamp())
                % self.window_seconds != 0
            ):

                raise ValueError(
                    "Analysis timestamps must align "
                    "with correlation window boundaries"
                )

        return self
