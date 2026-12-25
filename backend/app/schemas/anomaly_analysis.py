from typing import Literal
from datetime import timezone

from pydantic import (
    AwareDatetime,
    BaseModel,
    Field,
    model_validator,
)


class AnomalyAnalysisRequest(BaseModel):

    source: Literal[
        "manual_test",
        "synthetic_pcap",
    ]

    reference_start: AwareDatetime

    reference_cutoff: AwareDatetime

    observation_end: AwareDatetime

    window_seconds: int = Field(
        default=60,
        ge=60,
        le=3600,
    )

    persist: bool = False

    @model_validator(mode="after")
    def validate_analysis_range(self):

        self.reference_start = (
            self.reference_start.astimezone(timezone.utc)
        )

        self.reference_cutoff = (
            self.reference_cutoff.astimezone(timezone.utc)
        )

        self.observation_end = (
            self.observation_end.astimezone(timezone.utc)
        )

        if not (
            self.reference_start
            < self.reference_cutoff
            < self.observation_end
        ):
            raise ValueError(
                "Invalid reference or observation range"
            )

        for timestamp in (
            self.reference_start,
            self.reference_cutoff,
            self.observation_end,
        ):

            if (
                timestamp.microsecond != 0
                or int(timestamp.timestamp())
                % self.window_seconds != 0
            ):
                raise ValueError(
                    "Timestamps must align with window boundaries"
                )

        return self
