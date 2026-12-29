from datetime import datetime, timezone
from typing import Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_serializer,
)

from app.schemas.security_event import Severity

from app.schemas.incident_risk_assessment import (
    IncidentRiskAssessmentResponse,
)


class IncidentRiskAssessmentSaveRequest(BaseModel):

    model_config = ConfigDict(
        extra="forbid"
    )

    confirm: Literal[True]


class RiskSnapshotEvidence(BaseModel):

    model_config = ConfigDict(
        extra="forbid"
    )

    event_id: int = Field(
        gt=0,
    )

    severity: Severity

    source: str

    event_type: str

    source_ip: str | None


class IncidentRiskSnapshotResponse(BaseModel):

    model_config = ConfigDict(
        from_attributes=True
    )

    id: int = Field(
        gt=0,
    )

    incident_id: int = Field(
        gt=0,
    )

    fingerprint: str = Field(
        pattern=r"^[a-f0-9]{64}$",
    )

    assessment: IncidentRiskAssessmentResponse

    evidence: list[RiskSnapshotEvidence]

    created_at: datetime

    @field_serializer("created_at")
    def serialize_created_at(
        self,
        value: datetime,
    ) -> str:

        if value.tzinfo is None:

            value = value.replace(
                tzinfo=timezone.utc
            )

        return value.astimezone(
            timezone.utc
        ).isoformat()


class IncidentRiskAssessmentSaveResponse(BaseModel):

    created: bool

    snapshot: IncidentRiskSnapshotResponse

    automatic_response_allowed: Literal[False]


class IncidentRiskHistoryPage(BaseModel):

    incident_id: int

    total: int = Field(
        ge=0,
    )

    offset: int = Field(
        ge=0,
    )

    limit: int = Field(
        ge=1,
        le=200,
    )

    items: list[
        IncidentRiskSnapshotResponse
    ]