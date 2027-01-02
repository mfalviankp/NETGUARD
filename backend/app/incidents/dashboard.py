from datetime import (
    datetime,
    timedelta,
    timezone,
    time,
)

from sqlalchemy import (
    func,
    select,
)

from sqlalchemy.orm import Session

from app.models.incident import (
    Incident,
    incident_events,
)

from app.models.incident_lifecycle import (
    IncidentStatusHistory,
)

from app.models.incident_investigation_note import (
    IncidentInvestigationNote,
)

from app.correlation.risk_scoring import (
    classify_risk_level,
)


SEVERITIES = (
    "critical",
    "high",
    "medium",
    "low",
    "info",
)


STATUSES = (
    "open",
    "investigating",
    "resolved",
    "false_positive",
)


RISK_LEVELS = (
    "critical",
    "high",
    "medium",
    "low",
    "info",
)


# ==========================================
# Severity distribution
# ==========================================

def get_severity_counts(
    db: Session,
) -> dict:

    counts = dict.fromkeys(
        SEVERITIES,
        0,
    )

    statement = (
        select(
            Incident.severity,
            func.count(Incident.id),
        )
        .group_by(
            Incident.severity
        )
    )

    for severity, count in db.execute(
        statement
    ):

        counts[severity] = count

    return counts


# ==========================================
# Status distribution
# ==========================================

def get_status_counts(
    db: Session,
) -> dict:

    counts = dict.fromkeys(
        STATUSES,
        0,
    )

    statement = (
        select(
            Incident.status,
            func.count(Incident.id),
        )
        .group_by(
            Incident.status
        )
    )

    for status, count in db.execute(
        statement
    ):

        counts[status] = count

    return counts


# ==========================================
# Stored incident risk statistics
# ==========================================

def get_risk_statistics(
    db: Session,
) -> dict:

    level_counts = dict.fromkeys(
        RISK_LEVELS,
        0,
    )

    statement = (
        select(
            Incident.risk_score,
            func.count(Incident.id),
        )
        .group_by(
            Incident.risk_score
        )
    )

    total_records = 0

    total_score = 0

    highest_score = None

    for score, count in db.execute(
        statement
    ):

        level = classify_risk_level(
            score
        )

        level_counts[level] += count

        total_records += count

        total_score += score * count

        if (
            highest_score is None
            or score > highest_score
        ):

            highest_score = score

    average_score = (

        round(
            total_score / total_records,
            2,
        )

        if total_records

        else None
    )

    return {
        "basis": "stored_incident_risk_score",

        "average_score": average_score,

        "highest_score": highest_score,

        "level_counts": level_counts,
    }


# ==========================================
# Investigation activity
# ==========================================

def get_investigation_activity(
    db: Session,
) -> dict:

    note_statement = select(

        func.count(
            IncidentInvestigationNote.id
        ),

        func.count(
            func.distinct(
                IncidentInvestigationNote.incident_id
            )
        ),

    )

    total_notes, incidents_with_notes = (
        db.execute(note_statement).one()
    )

    total_transitions = db.scalar(

        select(func.count())

        .select_from(
            IncidentStatusHistory
        )

    ) or 0

    distinct_linked_events = db.scalar(

        select(
            func.count(
                func.distinct(
                    incident_events.c.event_id
                )
            )
        )

    ) or 0

    return {
        "total_notes": total_notes,

        "incidents_with_notes": (
            incidents_with_notes
        ),

        "total_status_transitions": (
            total_transitions
        ),

        "distinct_linked_events": (
            distinct_linked_events
        ),
    }


# ==========================================
# Aggregate activity by UTC calendar day
# ==========================================

def get_daily_counts(
    db: Session,
    timestamp_column,
    start_at: datetime,
    end_at: datetime,
) -> dict:

    day_column = func.date(
        timestamp_column
    ).label("day")

    statement = (

        select(
            day_column,
            func.count(),
        )

        .where(
            timestamp_column >= start_at,
            timestamp_column < end_at,
        )

        .group_by(
            day_column
        )

    )

    return {

        str(day): count

        for day, count in db.execute(
            statement
        )

    }


# ==========================================
# Incident activity trend
# ==========================================

def get_activity_trend(
    db: Session,
    *,
    days: int,
    now: datetime,
) -> dict:

    end_date = now.date()

    start_date = (
        end_date
        - timedelta(days=days - 1)
    )

    start_at = datetime.combine(

        start_date,

        time.min,

        tzinfo=timezone.utc,

    )

    end_at = datetime.combine(

        end_date + timedelta(days=1),

        time.min,

        tzinfo=timezone.utc,

    )

    incidents = get_daily_counts(
        db,
        Incident.created_at,
        start_at,
        end_at,
    )

    notes = get_daily_counts(
        db,
        IncidentInvestigationNote.created_at,
        start_at,
        end_at,
    )

    transitions = get_daily_counts(
        db,
        IncidentStatusHistory.created_at,
        start_at,
        end_at,
    )

    series = []

    for index in range(days):

        day = (
            start_date
            + timedelta(days=index)
        ).isoformat()

        series.append({
            "date": day,

            "incidents_created": (
                incidents.get(day, 0)
            ),

            "notes_created": (
                notes.get(day, 0)
            ),

            "status_transitions": (
                transitions.get(day, 0)
            ),
        })

    return {
        "days": days,

        "timezone": "UTC",

        "start_date": start_date.isoformat(),

        "end_date": end_date.isoformat(),

        "series": series,
    }


# ==========================================
# Main dashboard analytics
# ==========================================

def build_incident_dashboard(
    db: Session,
    *,
    days: int = 7,
    now: datetime | None = None,
) -> dict:

    if (
        type(days) is not int
        or not 1 <= days <= 90
    ):

        raise ValueError(
            "Dashboard days must be between 1 and 90."
        )

    if now is None:

        now = datetime.now(
            timezone.utc
        )

    if (
        now.tzinfo is None
        or now.utcoffset() is None
    ):

        raise ValueError(
            "Dashboard timestamp must be timezone-aware."
        )

    now = now.astimezone(
        timezone.utc
    )

    severity_counts = get_severity_counts(
        db
    )

    status_counts = get_status_counts(
        db
    )

    total_incidents = sum(
        status_counts.values()
    )

    active_incidents = (

        status_counts["open"]

        + status_counts["investigating"]

    )

    closed_incidents = (

        status_counts["resolved"]

        + status_counts["false_positive"]

    )

    return {
        "schema_version": 1,

        "source": "incident_database",

        "generated_at": now.isoformat(),

        "totals": {
            "total_incidents": total_incidents,

            "active_incidents": active_incidents,

            "closed_incidents": closed_incidents,
        },

        "severity_counts": severity_counts,

        "status_counts": status_counts,

        "risk": get_risk_statistics(
            db
        ),

        "activity": get_investigation_activity(
            db
        ),

        "trend": get_activity_trend(
            db,
            days=days,
            now=now,
        ),

        "limitations": [
            "Statistics describe stored incident records.",
            "Laboratory and synthetic records may be included.",
            "Risk metrics use stored incident risk scores.",
            "The selected date range applies only to daily trends.",
            "Daily trends use UTC calendar dates.",
            "No incident records or firewall rules are modified.",
        ],
    }