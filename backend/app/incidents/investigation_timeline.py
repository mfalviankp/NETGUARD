from datetime import datetime, timezone

from sqlalchemy import (
    func,
    literal,
    select,
    union_all,
)

from sqlalchemy.orm import Session

from app.models.incident import (
    Incident,
    incident_events,
)

from app.models.security_event import SecurityEvent

from app.models.correlation import (
    CorrelationRecord,
    IncidentRecommendationRecord,
)

from app.models.incident_correlation import (
    IncidentCorrelationLink,
)

from app.models.incident_lifecycle import (
    IncidentStatusHistory,
)

from app.models.foundation import ResponseAction

from app.models.incident_investigation_note import (
    IncidentInvestigationNote,
)


# ==========================================
# Supported timeline entry kinds
# ==========================================

TIMELINE_KINDS = frozenset({
    "security_event",
    "correlation_snapshot",
    "incident_recommendation",
    "incident_created",
    "status_transition",
    "response_action",
    "investigation_note",
})


class IncidentTimelineError(Exception):

    def __init__(
        self,
        code: str,
        message: str,
    ):

        self.code = code

        super().__init__(message)


# ==========================================
# UTC timestamp serialization
# ==========================================

def serialize_utc(value: datetime) -> str:

    if value.tzinfo is None:

        value = value.replace(
            tzinfo=timezone.utc,
        )

    return value.astimezone(
        timezone.utc,
    ).isoformat()


# ==========================================
# Timeline index helper
# ==========================================

def timeline_index_row(
    entity_id,
    timestamp,
    kind,
    priority,
):

    return select(
        entity_id.label("entity_id"),
        timestamp.label("occurred_at"),
        literal(kind).label("kind"),
        literal(priority).label("priority"),
    )


# ==========================================
# Build unified timeline index
# ==========================================

def build_timeline_index(
    incident_id: int,
    has_correlation: bool,
):

    statements = [

        # Linked security events

        timeline_index_row(
            SecurityEvent.id,
            SecurityEvent.detected_at,
            "security_event",
            10,
        )
        .select_from(SecurityEvent)
        .join(
            incident_events,
            incident_events.c.event_id
            == SecurityEvent.id,
        )
        .where(
            incident_events.c.incident_id
            == incident_id
        ),

        # Incident creation

        timeline_index_row(
            Incident.id,
            Incident.created_at,
            "incident_created",
            40,
        )
        .where(
            Incident.id == incident_id
        ),

        # Incident status transitions

        timeline_index_row(
            IncidentStatusHistory.id,
            IncidentStatusHistory.created_at,
            "status_transition",
            50,
        )
        .where(
            IncidentStatusHistory.incident_id
            == incident_id
        ),

        # Recorded response actions

        timeline_index_row(
            ResponseAction.id,
            ResponseAction.created_at,
            "response_action",
            60,
        )
        .where(
            ResponseAction.incident_id
            == incident_id
        ),

        # Investigation Notes - Stage 8.5.4

        timeline_index_row(
            IncidentInvestigationNote.id,
            IncidentInvestigationNote.created_at,
            "investigation_note",
            70,
        )
        .where(
            IncidentInvestigationNote.incident_id
            == incident_id
        ),
    ]

    if has_correlation:

        statements.extend([

            # Correlation snapshot

            timeline_index_row(
                IncidentCorrelationLink.incident_id,
                CorrelationRecord.created_at,
                "correlation_snapshot",
                20,
            )
            .select_from(IncidentCorrelationLink)
            .join(
                CorrelationRecord,
                CorrelationRecord.snapshot_id
                == IncidentCorrelationLink.correlation_snapshot_id,
            )
            .where(
                IncidentCorrelationLink.incident_id
                == incident_id
            ),

            # Incident recommendation

            timeline_index_row(
                IncidentCorrelationLink.incident_id,
                IncidentRecommendationRecord.created_at,
                "incident_recommendation",
                30,
            )
            .select_from(IncidentCorrelationLink)
            .join(
                IncidentRecommendationRecord,
                IncidentRecommendationRecord.correlation_snapshot_id
                == IncidentCorrelationLink.correlation_snapshot_id,
            )
            .where(
                IncidentCorrelationLink.incident_id
                == incident_id
            ),
        ])

    return union_all(
        *statements
    ).subquery()


# ==========================================
# Generic timeline entry builder
# ==========================================

def make_entry(
    *,
    entry_id,
    kind,
    occurred_at,
    recorded_at,
    title,
    description,
    source,
    details,
):

    return {
        "entry_id": entry_id,
        "kind": kind,

        "occurred_at": serialize_utc(
            occurred_at
        ),

        "recorded_at": serialize_utc(
            recorded_at
        ),

        "title": title,
        "description": description,
        "source": source,
        "details": details,
    }


# ==========================================
# Security event entry
# ==========================================

def security_event_entry(record):

    return make_entry(
        entry_id=f"security_event:{record.id}",
        kind="security_event",
        occurred_at=record.detected_at,
        recorded_at=record.created_at,
        title=record.title,
        description=record.description,
        source=record.source,

        details={
            "event_id": record.id,
            "event_type": record.event_type,
            "severity": record.severity,
            "source_ip": record.source_ip,
            "destination_ip": record.destination_ip,
            "source_port": record.source_port,
            "destination_port": record.destination_port,
            "protocol": record.protocol,
            "signature_id": record.signature_id,
            "risk_score": record.risk_score,
        },
    )


# ==========================================
# Correlation snapshot entry
# ==========================================

def correlation_entry(record, link):

    return make_entry(
        entry_id=f"correlation_snapshot:{record.snapshot_id}",
        kind="correlation_snapshot",
        occurred_at=record.created_at,
        recorded_at=record.created_at,
        title="Correlation snapshot saved",

        description=(
            "Saved correlation of related security events. "
            "Correlation is not proof of a confirmed attack."
        ),

        source=record.source,

        details={
            "snapshot_id": record.snapshot_id,
            "fingerprint": record.fingerprint,
            "assessment_scope": record.assessment_scope,
            "source_ip": record.source_ip,
            "event_count": record.event_count,
            "risk_score": record.risk_score,
            "risk_level": record.risk_level,

            "window_start": serialize_utc(
                record.window_start
            ),

            "window_end": serialize_utc(
                record.window_end
            ),

            "is_test_data": link.is_test_data,
        },
    )


# ==========================================
# Incident recommendation entry
# ==========================================

def recommendation_entry(record, link):

    return make_entry(
        entry_id=(
            "incident_recommendation:"
            + record.correlation_snapshot_id
        ),

        kind="incident_recommendation",
        occurred_at=record.created_at,
        recorded_at=record.created_at,
        title="Incident recommendation saved",

        description=record.details.get(
            "description"
        ),

        source="correlation_recommendation_engine",

        details={
            "recommendation_id": record.recommendation_id,
            "recommendation_type": record.recommendation_type,
            "snapshot_id": record.correlation_snapshot_id,
            "risk_score": record.risk_score,
            "risk_level": record.risk_level,
            "is_test_data": link.is_test_data,
        },
    )


# ==========================================
# Incident creation entry
# ==========================================

def incident_created_entry(incident, link):

    origin = (
        "correlation_recommendation"
        if link is not None
        else "manual"
    )

    return make_entry(
        entry_id=f"incident_created:{incident.id}",
        kind="incident_created",
        occurred_at=incident.created_at,
        recorded_at=incident.created_at,
        title="Incident created",

        description=(
            "Investigation incident record created."
        ),

        source="incident_management",

        details={
            "incident_id": incident.id,
            "origin": origin,

            "is_test_data": (
                link.is_test_data
                if link is not None
                else None
            ),

            "correlation_snapshot_id": (
                link.correlation_snapshot_id
                if link is not None
                else None
            ),
        },
    )


# ==========================================
# Status transition entry
# ==========================================

def status_transition_entry(record):

    return make_entry(
        entry_id=f"status_transition:{record.id}",
        kind="status_transition",
        occurred_at=record.created_at,
        recorded_at=record.created_at,

        title=(
            f"Status changed from {record.from_status} "
            f"to {record.to_status}"
        ),

        description=record.reason,
        source="incident_lifecycle",

        details={
            "history_id": record.id,
            "from_status": record.from_status,
            "to_status": record.to_status,
            "transition_type": record.transition_type,
            "actor": record.actor,
        },
    )


# ==========================================
# Response action entry
# ==========================================

def response_action_entry(record):

    return make_entry(
        entry_id=f"response_action:{record.id}",
        kind="response_action",
        occurred_at=record.created_at,
        recorded_at=record.created_at,

        title="Simulated response action recorded",

        description=record.reason,

        source="firewall_response",

        details={
            "response_action_id": record.id,
            "action": record.action,
            "target_ip": record.target_ip,
            "mode": record.mode,
            "status": record.status,
            "executed_on_firewall": False,
        },
    )


# ==========================================
# Investigation note entry - Stage 8.5.4
# ==========================================

def investigation_note_entry(record):

    category_name = (
        record.category
        .replace("_", " ")
        .title()
    )

    return make_entry(
        entry_id=f"investigation_note:{record.id}",

        kind="investigation_note",

        occurred_at=record.created_at,

        recorded_at=record.created_at,

        title=f"Investigation note: {category_name}",

        description=record.content,

        source="incident_investigation_notes",

        details={
            "note_id": record.id,

            "incident_id": record.incident_id,

            "category": record.category,

            "actor": record.actor,

            "related_event_id": record.related_event_id,
        },
    )


# ==========================================
# Load records for current page
# ==========================================

def load_page_records(
    db: Session,
    model,
    rows,
    kind,
):

    ids = [
        row.entity_id
        for row in rows
        if row.kind == kind
    ]

    if not ids:

        return {}

    records = db.scalars(
        select(model)
        .where(model.id.in_(ids))
    ).all()

    return {
        record.id: record
        for record in records
    }


# ==========================================
# Build complete incident timeline
# ==========================================

def build_incident_timeline(
    db: Session,
    *,
    incident_id: int,
    order: str = "asc",
    kind: str | None = None,
    offset: int = 0,
    limit: int = 50,
) -> dict:

    # Validate sorting order

    if order not in {"asc", "desc"}:

        raise IncidentTimelineError(
            "invalid_order",
            "Timeline order must be asc or desc.",
        )

    # Validate pagination

    if (
        type(offset) is not int
        or type(limit) is not int
        or offset < 0
        or not 1 <= limit <= 200
    ):

        raise IncidentTimelineError(
            "invalid_pagination",
            "Offset must be nonnegative and limit must be between 1 and 200.",
        )

    # Validate timeline entry kind

    if (
        kind is not None
        and kind not in TIMELINE_KINDS
    ):

        raise IncidentTimelineError(
            "invalid_kind",
            "Unsupported timeline entry kind.",
        )

    # Load incident

    incident = db.get(
        Incident,
        incident_id,
    )

    if incident is None:

        raise IncidentTimelineError(
            "not_found",
            "Incident not found.",
        )

    # Load correlation provenance

    link = db.get(
        IncidentCorrelationLink,
        incident_id,
    )

    group = None

    recommendation = None

    if link is not None:

        group = db.get(
            CorrelationRecord,
            link.correlation_snapshot_id,
        )

        recommendation = db.get(
            IncidentRecommendationRecord,
            link.correlation_snapshot_id,
        )

        if group is None or recommendation is None:

            raise IncidentTimelineError(
                "invalid_provenance",
                "Incident correlation provenance is incomplete.",
            )

    # Build the unified timeline index

    index = build_timeline_index(
        incident_id,
        link is not None,
    )

    conditions = []

    if kind is not None:

        conditions.append(
            index.c.kind == kind
        )

    # Count matching entries

    total = db.scalar(
        select(func.count())
        .select_from(index)
        .where(*conditions)
    ) or 0

    # Stable chronological sorting

    if order == "asc":

        ordering = (
            index.c.occurred_at.asc(),
            index.c.priority.asc(),
            index.c.entity_id.asc(),
        )

    else:

        ordering = (
            index.c.occurred_at.desc(),
            index.c.priority.desc(),
            index.c.entity_id.desc(),
        )

    # Fetch only the requested page

    rows = db.execute(

        select(index)
        .where(*conditions)
        .order_by(*ordering)
        .offset(offset)
        .limit(limit)

    ).all()

    # Load security events

    security_events = load_page_records(
        db,
        SecurityEvent,
        rows,
        "security_event",
    )

    # Load lifecycle status history

    status_history = load_page_records(
        db,
        IncidentStatusHistory,
        rows,
        "status_transition",
    )

    # Load response actions

    response_actions = load_page_records(
        db,
        ResponseAction,
        rows,
        "response_action",
    )

    # Load investigation notes

    investigation_notes = load_page_records(
        db,
        IncidentInvestigationNote,
        rows,
        "investigation_note",
    )

    items = []

    for row in rows:

        if row.kind == "security_event":

            item = security_event_entry(
                security_events[row.entity_id]
            )

        elif row.kind == "correlation_snapshot":

            item = correlation_entry(
                group,
                link,
            )

        elif row.kind == "incident_recommendation":

            item = recommendation_entry(
                recommendation,
                link,
            )

        elif row.kind == "incident_created":

            item = incident_created_entry(
                incident,
                link,
            )

        elif row.kind == "status_transition":

            item = status_transition_entry(
                status_history[row.entity_id]
            )

        elif row.kind == "investigation_note":

            item = investigation_note_entry(
                investigation_notes[row.entity_id]
            )

        elif row.kind == "response_action":

            item = response_action_entry(
                response_actions[row.entity_id]
            )

        else:

            raise IncidentTimelineError(
                "invalid_kind",
                "Unsupported timeline entry kind.",
            )

        items.append(item)

    return {
        "incident_id": incident_id,
        "order": order,
        "kind": kind,
        "total": total,
        "offset": offset,
        "limit": limit,
        "items": items,
    }