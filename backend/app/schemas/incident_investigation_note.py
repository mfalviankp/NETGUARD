from datetime import datetime, timezone
from typing import Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_serializer,
)


NoteCategory = Literal[
    "observation",
    "evidence",
    "analysis",
    "decision",
    "follow_up",
]


class IncidentInvestigationNoteCreate(BaseModel):

    model_config = ConfigDict(
        extra="forbid",
        str_strip_whitespace=True,
    )

    category: NoteCategory

    content: str = Field(
        min_length=1,
        max_length=4000,
    )

    related_event_id: int | None = Field(
        default=None,
        gt=0,
        strict=True,
    )


class IncidentInvestigationNoteResponse(BaseModel):

    model_config = ConfigDict(
        from_attributes=True,
    )

    id: int

    incident_id: int

    category: NoteCategory

    content: str

    actor: str

    related_event_id: int | None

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


class IncidentInvestigationNotesPage(BaseModel):

    incident_id: int

    category: NoteCategory | None

    total: int

    offset: int

    limit: int

    items: list[IncidentInvestigationNoteResponse]