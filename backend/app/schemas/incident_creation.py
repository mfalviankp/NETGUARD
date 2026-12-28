from datetime import datetime, timezone
from typing import Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_serializer,
    field_validator,
)

from app.schemas.incident import IncidentResponse


class IncidentFromRecommendationRequest(BaseModel):

    model_config = ConfigDict(
        extra="forbid",
    )

    confirm: bool = Field(strict=True)

    @field_validator("confirm")
    @classmethod
    def require_confirmation(cls, value):

        if value is not True:

            raise ValueError(
                "Explicit incident creation confirmation is required."
            )

        return value


class IncidentCorrelationProvenance(BaseModel):

    model_config = ConfigDict(
        from_attributes=True,
    )

    incident_id: int

    correlation_snapshot_id: str

    correlation_fingerprint: str

    recommendation_id: str

    recommendation_type: Literal[
        "lab_review",
        "incident_review",
    ]

    assessment_scope: str

    is_test_data: bool

    created_at: datetime

    @field_serializer("created_at")
    def serialize_created_at(
        self,
        value: datetime,
    ):

        if value.tzinfo is None:

            value = value.replace(
                tzinfo=timezone.utc,
            )

        return value.astimezone(
            timezone.utc,
        ).isoformat()


class IncidentCreationResponse(BaseModel):

    created: bool

    requested_snapshot_id: str

    incident: IncidentResponse

    provenance: IncidentCorrelationProvenance

    automatic_response_allowed: Literal[False] = False


class IncidentProvenanceResponse(BaseModel):

    incident_id: int

    origin: Literal[
        "manual",
        "correlation_recommendation",
    ]

    provenance: IncidentCorrelationProvenance | None
