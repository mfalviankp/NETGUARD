from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.incident import Incident
from app.models.security_event import SecurityEvent
from app.schemas.incident import IncidentCreate, IncidentResponse, IncidentStatus, IncidentStatusUpdate
from app.schemas.security_event import Severity, SecurityEventResponse

from fastapi import Path

from app.incidents.investigation_timeline import (
    IncidentTimelineError,
    build_incident_timeline,
)

from app.schemas.investigation_timeline import (
    TimelineKind,
    TimelineOrder,
    IncidentTimelinePage,
)

from sqlalchemy.exc import (
    OperationalError,
    SQLAlchemyError,
)

from app.models.incident_lifecycle import (
    IncidentStatusHistory,
)

from app.incidents.lifecycle import (
    CLOSED_STATUSES,
    IncidentLifecycleError,
    get_allowed_transitions,
    transition_incident,
)

from app.schemas.incident_lifecycle import (
    IncidentLifecycleResponse,
    IncidentStatusHistoryPage,
)

router = APIRouter(prefix="/api/incidents", tags=["Incidents"])


def require_incident(db: Session, incident_id: int) -> Incident:
    incident = db.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    return incident


@router.get("", response_model=list[IncidentResponse])
def list_incidents(
    severity: Severity | None = None,
    status: IncidentStatus | None = None,
    offset: int = Query(default=0, ge=0),
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
):
    statement = select(Incident)
    if severity is not None:
        statement = statement.where(Incident.severity == severity)
    if status is not None:
        statement = statement.where(Incident.status == status)
    return db.scalars(statement.order_by(Incident.created_at.desc(), Incident.id.desc()).offset(offset).limit(limit)).all()


@router.get("/summary")
def incident_summary(db: Session = Depends(get_db)):
    severity_counts = dict.fromkeys(["critical", "high", "medium", "low", "info"], 0)
    status_counts = dict.fromkeys(["open", "investigating", "resolved", "false_positive"], 0)
    for severity, count in db.execute(select(Incident.severity, func.count(Incident.id)).group_by(Incident.severity)):
        severity_counts[severity] = count
    for incident_status, count in db.execute(select(Incident.status, func.count(Incident.id)).group_by(Incident.status)):
        status_counts[incident_status] = count
    return {
        "total_incidents": sum(status_counts.values()),
        "active_incidents": status_counts["open"] + status_counts["investigating"],
        "severity_counts": severity_counts,
        "status_counts": status_counts,
    }


@router.get("/{incident_id}", response_model=IncidentResponse)
def get_incident(incident_id: int, db: Session = Depends(get_db)):
    return require_incident(db, incident_id)


@router.get("/{incident_id}/events", response_model=list[SecurityEventResponse])
def get_incident_events(incident_id: int, db: Session = Depends(get_db)):
    return require_incident(db, incident_id).events


@router.post("", response_model=IncidentResponse, status_code=status.HTTP_201_CREATED)
def create_incident(data: IncidentCreate, db: Session = Depends(get_db)):
    events = []
    if data.event_ids:
        events = list(db.scalars(select(SecurityEvent).where(SecurityEvent.id.in_(data.event_ids))).all())
        found = {event.id for event in events}
        missing = sorted(set(data.event_ids) - found)
        if missing:
            raise HTTPException(status_code=404, detail={"message": "Security events not found", "event_ids": missing})
    incident = Incident(
        title=data.title, description=data.description, severity=data.severity,
        risk_score=data.risk_score, status="open",
        source_ip=str(data.source_ip) if data.source_ip is not None else None,
        destination_ip=str(data.destination_ip) if data.destination_ip is not None else None,
        events=events,
    )
    db.add(incident)
    db.commit()
    db.refresh(incident)
    return incident


@router.patch(
    "/{incident_id}/status",
    response_model=IncidentResponse,
)
def update_incident_status(
    incident_id: int,
    data: IncidentStatusUpdate,
    db: Session = Depends(get_db),
):

    try:

        result = transition_incident(
            db,
            incident_id=incident_id,
            target_status=data.status,
            expected_status=data.expected_status,
            reason=data.reason,
        )

        payload = IncidentResponse.model_validate(
            result.incident
        )

        if result.changed:

            db.commit()

        return payload

    except IncidentLifecycleError as exc:

        db.rollback()

        if exc.code == "not_found":

            status_code = 404

        elif exc.code in {
            "invalid_status",
            "invalid_reason",
            "reason_required",
        }:

            status_code = 422

        else:

            status_code = 409

        raise HTTPException(
            status_code=status_code,
            detail={
                "code": exc.code,
                "message": str(exc),
            },
        ) from exc

    except OperationalError as exc:

        db.rollback()

        raise HTTPException(
            status_code=503,
            detail="Incident database is temporarily unavailable.",
        ) from exc

    except SQLAlchemyError as exc:

        db.rollback()

        raise HTTPException(
            status_code=500,
            detail="Incident lifecycle transaction failed.",
        ) from exc


@router.get(
    "/{incident_id}/lifecycle",
    response_model=IncidentLifecycleResponse,
)
def get_incident_lifecycle(
    incident_id: int,
    db: Session = Depends(get_db),
):

    incident = require_incident(
        db,
        incident_id,
    )

    allowed = get_allowed_transitions(
        incident.status
    )

    return {
        "incident_id": incident.id,
        "status": incident.status,
        "updated_at": incident.updated_at,
        "resolved_at": incident.resolved_at,
        "allowed_transitions": [
            {
                "target_status": target,
                "reason_required": (
                    target in CLOSED_STATUSES
                    or incident.status in CLOSED_STATUSES
                ),
            }
            for target in allowed
        ],
    }


@router.get(
    "/{incident_id}/status-history",
    response_model=IncidentStatusHistoryPage,
)
def get_incident_status_history(
    incident_id: int,
    offset: int = Query(
        default=0,
        ge=0,
    ),
    limit: int = Query(
        default=50,
        ge=1,
        le=200,
    ),
    db: Session = Depends(get_db),
):

    require_incident(
        db,
        incident_id,
    )

    condition = (
        IncidentStatusHistory.incident_id
        == incident_id
    )

    total = db.scalar(
        select(func.count())
        .select_from(IncidentStatusHistory)
        .where(condition)
    ) or 0

    statement = (
        select(IncidentStatusHistory)
        .where(condition)
        .order_by(
            IncidentStatusHistory.created_at.desc(),
            IncidentStatusHistory.id.desc(),
        )
        .offset(offset)
        .limit(limit)
    )

    items = db.scalars(
        statement
    ).all()

    return {
        "total": total,
        "offset": offset,
        "limit": limit,
        "items": items,
    }

@router.get(
    "/{incident_id}/timeline",
    response_model=IncidentTimelinePage,
)
def get_incident_timeline(
    incident_id: int = Path(gt=0),
    order: TimelineOrder = "asc",
    kind: TimelineKind | None = None,
    offset: int = Query(
        default=0,
        ge=0,
    ),
    limit: int = Query(
        default=50,
        ge=1,
        le=200,
    ),
    db: Session = Depends(get_db),
):

    try:

        return build_incident_timeline(
            db,
            incident_id=incident_id,
            order=order,
            kind=kind,
            offset=offset,
            limit=limit,
        )

    except IncidentTimelineError as exc:

        if exc.code == "not_found":

            status_code = 404

        elif exc.code == "invalid_provenance":

            status_code = 409

        else:

            status_code = 422

        raise HTTPException(
            status_code=status_code,
            detail={
                "code": exc.code,
                "message": str(exc),
            },
        ) from exc

    except OperationalError as exc:

        raise HTTPException(
            status_code=503,
            detail="Incident timeline database is temporarily unavailable.",
        ) from exc

    except SQLAlchemyError as exc:

        raise HTTPException(
            status_code=500,
            detail="Unable to read incident timeline.",
        ) from exc
