from typing import Literal

from pydantic import BaseModel

from app.schemas.incident import (
    IncidentResponse,
    IncidentStatus,
)

from app.schemas.security_event import Severity


IncidentQueueSort = Literal[
    "priority",
    "risk_desc",
    "severity_desc",
    "newest",
    "oldest",
]


class IncidentQueueFilters(BaseModel):

    q: str | None

    status: IncidentStatus | None

    severity: Severity | None

    min_risk_score: int | None

    max_risk_score: int | None


class IncidentQueuePage(BaseModel):

    total: int

    offset: int

    limit: int

    sort: IncidentQueueSort

    filters: IncidentQueueFilters

    items: list[IncidentResponse]