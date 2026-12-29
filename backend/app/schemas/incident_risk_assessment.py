from typing import Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
)

from app.schemas.incident import IncidentStatus
from app.schemas.security_event import Severity


AssessmentScope = Literal[
    "lab_or_synthetic",
    "offline_alert_review",
    "unverified_origin",
    "mixed_provenance",
    "no_linked_evidence",
]


EventAssessmentScope = Literal[
    "lab_or_synthetic",
    "offline_alert_review",
    "unverified_origin",
]


AssessmentStatus = Literal[
    "ready",
    "insufficient_evidence",
]


class RiskAssessmentComponent(BaseModel):

    model_config = ConfigDict(
        extra="forbid"
    )

    name: str

    points: int = Field(
        ge=0,
    )

    description: str


class IncidentRiskAssessmentResponse(BaseModel):

    model_config = ConfigDict(
        extra="forbid"
    )

    schema_version: Literal[1]

    source: Literal[
        "incident_linked_security_events"
    ]

    mode: Literal["preview"]

    incident_id: int = Field(
        gt=0,
    )

    incident_status: IncidentStatus

    current_severity: Severity

    current_risk_score: int = Field(
        ge=0,
        le=100,
    )

    current_risk_level: Severity

    evidence_count: int = Field(
        ge=0,
    )

    evidence_event_ids: list[int]

    duplicate_events: int = Field(
        ge=0,
    )

    source_counts: dict[str, int]

    scope_counts: dict[str, int]

    assessment_scope: AssessmentScope

    is_test_data: bool | None

    contains_test_data: bool

    automatic_response_allowed: Literal[False]

    limitations: list[str]

    assessment_status: AssessmentStatus

    recommended_risk_score: int | None = Field(
        ge=0,
        le=100,
    )

    recommended_risk_level: Severity | None

    uncapped_score: int | None = Field(
        ge=0,
    )

    score_delta: int | None = Field(
        ge=-100,
        le=100,
    )

    primary_event_id: int | None = Field(
        gt=0,
    )

    primary_event_severity: Severity | None

    primary_event_source: str | None

    primary_assessment_scope: (
        EventAssessmentScope | None
    )

    related_event_count: int = Field(
        ge=0,
    )

    components: list[
        RiskAssessmentComponent
    ]