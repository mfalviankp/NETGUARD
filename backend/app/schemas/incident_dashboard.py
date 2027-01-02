from datetime import (
    date,
    datetime,
    timezone,
)

from typing import Literal

from pydantic import (
    BaseModel,
    AwareDatetime,
    field_serializer,
)


class IncidentDashboardTotals(BaseModel):

    total_incidents: int

    active_incidents: int

    closed_incidents: int


class IncidentRiskStatistics(BaseModel):

    basis: Literal[
        "stored_incident_risk_score"
    ]

    average_score: float | None

    highest_score: int | None

    level_counts: dict[str, int]


class IncidentInvestigationActivity(BaseModel):

    total_notes: int

    incidents_with_notes: int

    total_status_transitions: int

    distinct_linked_events: int


class IncidentDailyTrend(BaseModel):

    date: date

    incidents_created: int

    notes_created: int

    status_transitions: int


class IncidentDashboardTrend(BaseModel):

    days: int

    timezone: Literal["UTC"]

    start_date: date

    end_date: date

    series: list[IncidentDailyTrend]


class IncidentDashboardResponse(BaseModel):

    schema_version: Literal[1]

    source: Literal["incident_database"]

    generated_at: AwareDatetime

    totals: IncidentDashboardTotals

    severity_counts: dict[str, int]

    status_counts: dict[str, int]

    risk: IncidentRiskStatistics

    activity: IncidentInvestigationActivity

    trend: IncidentDashboardTrend

    limitations: list[str]

    @field_serializer("generated_at")
    def serialize_generated_at(
        self,
        value: datetime,
    ) -> str:

        return value.astimezone(
            timezone.utc
        ).isoformat()