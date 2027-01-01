from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.incident import Incident
from app.models.foundation import add_audit

from app.models.incident_investigation_note import (
    IncidentInvestigationNote,
)


NOTE_CATEGORIES = {
    "observation",
    "evidence",
    "analysis",
    "decision",
    "follow_up",
}


MAX_NOTE_LENGTH = 4000


class IncidentNoteError(ValueError):

    def __init__(
        self,
        code: str,
        message: str,
    ):

        self.code = code

        super().__init__(message)


def require_note_incident(
    db: Session,
    incident_id: int,
) -> Incident:

    if (
        type(incident_id) is not int
        or incident_id <= 0
    ):

        raise IncidentNoteError(
            "invalid_incident_id",
            "Incident ID must be positive",
        )

    incident = db.get(
        Incident,
        incident_id,
    )

    if incident is None:

        raise IncidentNoteError(
            "not_found",
            "Incident not found",
        )

    return incident


def validate_note_category(
    category: str,
) -> str:

    if (
        not isinstance(category, str)
        or category not in NOTE_CATEGORIES
    ):

        raise IncidentNoteError(
            "invalid_category",
            "Unsupported investigation note category",
        )

    return category


def validate_note_content(
    content: str,
) -> str:

    if not isinstance(content, str):

        raise IncidentNoteError(
            "invalid_content",
            "Note content must be a string",
        )

    normalized = content.strip()

    if not normalized:

        raise IncidentNoteError(
            "invalid_content",
            "Note content cannot be empty",
        )

    if len(normalized) > MAX_NOTE_LENGTH:

        raise IncidentNoteError(
            "invalid_content",
            "Note content exceeds 4000 characters",
        )

    return normalized


def create_investigation_note(
    db: Session,
    *,
    incident_id: int,
    category: str,
    content: str,
    related_event_id: int | None = None,
) -> IncidentInvestigationNote:

    incident = require_note_incident(
        db,
        incident_id,
    )

    category = validate_note_category(
        category
    )

    content = validate_note_content(
        content
    )

    if related_event_id is not None:

        if (
            type(related_event_id) is not int
            or related_event_id <= 0
        ):

            raise IncidentNoteError(
                "invalid_event",
                "Related event ID must be positive",
            )

        if related_event_id not in incident.event_ids:

            raise IncidentNoteError(
                "invalid_event",
                "Related security event is not "
                "linked to this incident",
            )

    note = IncidentInvestigationNote(
        incident_id=incident.id,

        category=category,

        content=content,

        actor="local",

        related_event_id=related_event_id,
    )

    db.add(note)

    db.flush()

    # Save an audit record without copying
    # the potentially sensitive note text.

    add_audit(
        db,

        action="incident.investigation_note.created",

        resource_type="incident_investigation_note",

        resource_id=note.id,

        details={
            "incident_id": incident.id,

            "category": note.category,

            "related_event_id": (
                note.related_event_id
            ),

            "content_length": len(note.content),
        },
    )

    db.flush()

    # The caller controls commit and rollback.

    return note


def list_investigation_notes(
    db: Session,
    *,
    incident_id: int,
    category: str | None = None,
    offset: int = 0,
    limit: int = 50,
) -> dict:

    require_note_incident(
        db,
        incident_id,
    )

    if (
        type(offset) is not int
        or offset < 0
        or type(limit) is not int
        or not 1 <= limit <= 200
    ):

        raise IncidentNoteError(
            "invalid_pagination",
            "Invalid offset or limit",
        )

    model = IncidentInvestigationNote

    conditions = [
        model.incident_id == incident_id
    ]

    if category is not None:

        category = validate_note_category(
            category
        )

        conditions.append(
            model.category == category
        )

    total = db.scalar(
        select(func.count())
        .select_from(model)
        .where(*conditions)
    ) or 0

    statement = (
        select(model)
        .where(*conditions)
        .order_by(
            model.created_at.desc(),
            model.id.desc(),
        )
        .offset(offset)
        .limit(limit)
    )

    items = db.scalars(
        statement
    ).all()

    return {
        "incident_id": incident_id,

        "category": category,

        "total": total,

        "offset": offset,

        "limit": limit,

        "items": items,
    }