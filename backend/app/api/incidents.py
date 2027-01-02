from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Path,
    Query,
    Response,
    status,
)

from sqlalchemy import func, select

from sqlalchemy.exc import (
    OperationalError,
    SQLAlchemyError,
)

from sqlalchemy.orm import Session

from app.database.session import get_db

from app.models.incident import Incident

from app.models.security_event import SecurityEvent

from app.models.incident_lifecycle import (
    IncidentStatusHistory,
)

from app.schemas.incident import (
    IncidentCreate,
    IncidentResponse,
    IncidentStatus,
    IncidentStatusUpdate,
)

from app.schemas.security_event import (
    Severity,
    SecurityEventResponse,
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

from app.incidents.investigation_timeline import (
    IncidentTimelineError,
    build_incident_timeline,
)

from app.schemas.investigation_timeline import (
    TimelineKind,
    TimelineOrder,
    IncidentTimelinePage,
)

from app.incidents.risk_assessment import (
    assess_incident_risk,
)

from app.schemas.incident_risk_assessment import (
    IncidentRiskAssessmentResponse,
)

from app.incidents.risk_assessment_history import (
    save_incident_risk_assessment,
    get_incident_risk_history,
)

from app.schemas.incident_risk_history import (
    IncidentRiskAssessmentSaveRequest,
    IncidentRiskAssessmentSaveResponse,
    IncidentRiskSnapshotResponse,
    IncidentRiskHistoryPage,
)

from app.incidents.investigation_notes import (
    IncidentNoteError,
    create_investigation_note,
    list_investigation_notes,
)

from app.schemas.incident_investigation_note import (
    NoteCategory,
    IncidentInvestigationNoteCreate,
    IncidentInvestigationNoteResponse,
    IncidentInvestigationNotesPage,
)
from app.incidents.dashboard import (
    build_incident_dashboard,
)

from app.schemas.incident_dashboard import (
    IncidentDashboardResponse,
)
from app.incidents.incident_queue import (
    build_incident_queue,
)

from app.schemas.incident_queue import (
    IncidentQueueSort,
    IncidentQueuePage,
)

router = APIRouter(
    prefix="/api/incidents",
    tags=["Incidents"],
)


# ==========================================
# Incident helper
# ==========================================

def require_incident(
    db: Session,
    incident_id: int,
) -> Incident:

    incident = db.get(
        Incident,
        incident_id,
    )

    if incident is None:

        raise HTTPException(
            status_code=404,
            detail="Incident not found",
        )

    return incident


# ==========================================
# List incidents
# ==========================================

@router.get(
    "",
    response_model=list[IncidentResponse],
)
def list_incidents(
    severity: Severity | None = None,
    status: IncidentStatus | None = None,
    offset: int = Query(
        default=0,
        ge=0,
    ),
    limit: int = Query(
        default=100,
        ge=1,
        le=500,
    ),
    db: Session = Depends(get_db),
):

    statement = select(Incident)

    if severity is not None:

        statement = statement.where(
            Incident.severity == severity
        )

    if status is not None:

        statement = statement.where(
            Incident.status == status
        )

    statement = (
        statement
        .order_by(
            Incident.created_at.desc(),
            Incident.id.desc(),
        )
        .offset(offset)
        .limit(limit)
    )

    return db.scalars(statement).all()


# ==========================================
# Incident summary
# ==========================================

@router.get("/summary")
def incident_summary(
    db: Session = Depends(get_db),
):

    severity_counts = dict.fromkeys(
        [
            "critical",
            "high",
            "medium",
            "low",
            "info",
        ],
        0,
    )

    status_counts = dict.fromkeys(
        [
            "open",
            "investigating",
            "resolved",
            "false_positive",
        ],
        0,
    )

    severity_statement = (
        select(
            Incident.severity,
            func.count(Incident.id),
        )
        .group_by(Incident.severity)
    )

    for severity, count in db.execute(
        severity_statement
    ):

        severity_counts[severity] = count

    status_statement = (
        select(
            Incident.status,
            func.count(Incident.id),
        )
        .group_by(Incident.status)
    )

    for incident_status, count in db.execute(
        status_statement
    ):

        status_counts[incident_status] = count

    return {
        "total_incidents": sum(
            status_counts.values()
        ),
        "active_incidents": (
            status_counts["open"]
            + status_counts["investigating"]
        ),
        "severity_counts": severity_counts,
        "status_counts": status_counts,
    }

# ==========================================
# Incident Dashboard Analytics - Stage 8.6.1
# ==========================================

@router.get(
    "/dashboard",

    response_model=IncidentDashboardResponse,

    summary="Get incident dashboard analytics",

    description=(
        "Return aggregate incident statistics, "
        "stored risk score distribution, "
        "investigation activity, and UTC daily trends. "
        "The operation is read-only."
    ),
)
def get_incident_dashboard(

    days: int = Query(
        default=7,
        ge=1,
        le=90,
    ),

    db: Session = Depends(get_db),

):

    try:

        return build_incident_dashboard(
            db,

            days=days,
        )

    except OperationalError as exc:

        raise HTTPException(

            status_code=503,

            detail=(
                "Incident dashboard database "
                "is temporarily unavailable."
            ),

        ) from exc

    except SQLAlchemyError as exc:

        raise HTTPException(

            status_code=500,

            detail=(
                "Unable to generate "
                "incident dashboard analytics."
            ),

        ) from exc
# ==========================================
# Incident Queue - Stage 8.6.3
# ==========================================

@router.get(
    "/queue",

    response_model=IncidentQueuePage,

    summary="Get prioritized incident queue",

    description=(
        "Search, filter, sort, and paginate "
        "stored incident records. "
        "Priority sorting places active incidents "
        "before closed incidents, followed by "
        "stored risk score and assigned severity. "
        "This operation is read-only."
    ),
)
def get_incident_queue(

    q: str | None = Query(
        default=None,
        max_length=100,
    ),

    status: IncidentStatus | None = None,

    severity: Severity | None = None,

    min_risk_score: int | None = Query(
        default=None,
        ge=0,
        le=100,
    ),

    max_risk_score: int | None = Query(
        default=None,
        ge=0,
        le=100,
    ),

    sort: IncidentQueueSort = "priority",

    offset: int = Query(
        default=0,
        ge=0,
    ),

    limit: int = Query(
        default=20,
        ge=1,
        le=100,
    ),

    db: Session = Depends(get_db),

):

    try:

        return build_incident_queue(

            db,

            q=q,

            status=status,

            severity=severity,

            min_risk_score=min_risk_score,

            max_risk_score=max_risk_score,

            sort=sort,

            offset=offset,

            limit=limit,

        )

    except ValueError as exc:

        raise HTTPException(

            status_code=422,

            detail=str(exc),

        ) from exc

    except OperationalError as exc:

        raise HTTPException(

            status_code=503,

            detail=(
                "Incident queue database "
                "is temporarily unavailable."
            ),

        ) from exc

    except SQLAlchemyError as exc:

        raise HTTPException(

            status_code=500,

            detail=(
                "Unable to load incident queue."
            ),

        ) from exc
# ==========================================
# Incident detail
# ==========================================

@router.get(
    "/{incident_id}",
    response_model=IncidentResponse,
)
def get_incident(
    incident_id: int,
    db: Session = Depends(get_db),
):

    return require_incident(
        db,
        incident_id,
    )


# ==========================================
# Linked security events
# ==========================================

@router.get(
    "/{incident_id}/events",
    response_model=list[SecurityEventResponse],
)
def get_incident_events(
    incident_id: int,
    db: Session = Depends(get_db),
):

    incident = require_incident(
        db,
        incident_id,
    )

    return incident.events


# ==========================================
# Create incident
# ==========================================

@router.post(
    "",
    response_model=IncidentResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_incident(
    data: IncidentCreate,
    db: Session = Depends(get_db),
):

    events = []

    if data.event_ids:

        statement = select(
            SecurityEvent
        ).where(
            SecurityEvent.id.in_(
                data.event_ids
            )
        )

        events = list(
            db.scalars(statement).all()
        )

        found = {
            event.id
            for event in events
        }

        missing = sorted(
            set(data.event_ids) - found
        )

        if missing:

            raise HTTPException(
                status_code=404,
                detail={
                    "message": (
                        "Security events not found"
                    ),
                    "event_ids": missing,
                },
            )

    incident = Incident(
        title=data.title,
        description=data.description,
        severity=data.severity,
        risk_score=data.risk_score,
        status="open",

        source_ip=(
            str(data.source_ip)
            if data.source_ip is not None
            else None
        ),

        destination_ip=(
            str(data.destination_ip)
            if data.destination_ip is not None
            else None
        ),

        events=events,
    )

    db.add(incident)

    db.commit()

    db.refresh(incident)

    return incident


# ==========================================
# Incident lifecycle status update
# ==========================================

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
            detail=(
                "Incident database is "
                "temporarily unavailable."
            ),
        ) from exc

    except SQLAlchemyError as exc:

        db.rollback()

        raise HTTPException(
            status_code=500,
            detail=(
                "Incident lifecycle "
                "transaction failed."
            ),
        ) from exc


# ==========================================
# Incident lifecycle information
# ==========================================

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


# ==========================================
# Incident status history
# ==========================================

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


# ==========================================
# Investigation Timeline - Stage 8.3.2
# ==========================================

@router.get(
    "/{incident_id}/timeline",
    response_model=IncidentTimelinePage,
)
def get_incident_timeline(
    incident_id: int = Path(
        gt=0,
    ),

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
            detail=(
                "Incident timeline database is "
                "temporarily unavailable."
            ),
        ) from exc

    except SQLAlchemyError as exc:

        raise HTTPException(
            status_code=500,
            detail=(
                "Unable to read incident timeline."
            ),
        ) from exc


# ==========================================
# Risk Assessment Preview - Stage 8.4.2
# ==========================================

@router.get(
    "/{incident_id}/risk-assessment",

    response_model=IncidentRiskAssessmentResponse,

    summary="Assess incident risk",

    description=(
        "Generate a read-only risk assessment "
        "from incident-linked security evidence. "
        "The assessment does not modify incident "
        "records or execute firewall actions."
    ),

    responses={
        404: {
            "description": "Incident not found",
        },

        409: {
            "description": (
                "Incident evidence cannot be assessed"
            ),
        },

        503: {
            "description": (
                "Database temporarily unavailable"
            ),
        },
    },
)
def get_incident_risk_assessment(
    incident_id: int = Path(
        gt=0,
    ),

    db: Session = Depends(get_db),
):

    try:

        incident = require_incident(
            db,
            incident_id,
        )

        return assess_incident_risk(
            incident
        )

    except ValueError as exc:

        raise HTTPException(
            status_code=409,
            detail=str(exc),
        ) from exc

    except OperationalError as exc:

        raise HTTPException(
            status_code=503,
            detail=(
                "Incident risk assessment database "
                "is temporarily unavailable."
            ),
        ) from exc

    except SQLAlchemyError as exc:

        raise HTTPException(
            status_code=500,
            detail=(
                "Unable to assess incident risk."
            ),
        ) from exc


# ==========================================
# Save Risk Assessment - Stage 8.4.3
# ==========================================

@router.post(
    "/{incident_id}/risk-assessment",

    response_model=IncidentRiskAssessmentSaveResponse,

    status_code=status.HTTP_201_CREATED,
)
def create_incident_risk_assessment(
    data: IncidentRiskAssessmentSaveRequest,

    response: Response,

    incident_id: int = Path(
        gt=0,
    ),

    db: Session = Depends(get_db),
):

    try:

        incident = require_incident(
            db,
            incident_id,
        )

        created, snapshot = (
            save_incident_risk_assessment(
                db,
                incident,
            )
        )

        payload = IncidentRiskAssessmentSaveResponse(
            created=created,

            snapshot=(
                IncidentRiskSnapshotResponse
                .model_validate(snapshot)
            ),

            automatic_response_allowed=False,
        )

        db.commit()

        if not created:

            response.status_code = (
                status.HTTP_200_OK
            )

        return payload

    except ValueError as exc:

        db.rollback()

        raise HTTPException(
            status_code=409,
            detail=str(exc),
        ) from exc

    except OperationalError as exc:

        db.rollback()

        raise HTTPException(
            status_code=503,
            detail=(
                "Risk assessment database "
                "is temporarily unavailable."
            ),
        ) from exc

    except SQLAlchemyError as exc:

        db.rollback()

        raise HTTPException(
            status_code=500,
            detail=(
                "Risk assessment transaction failed."
            ),
        ) from exc


# ==========================================
# Risk Assessment History - Stage 8.4.3
# ==========================================

@router.get(
    "/{incident_id}/risk-assessment/history",

    response_model=IncidentRiskHistoryPage,
)
def list_incident_risk_assessments(
    incident_id: int = Path(
        gt=0,
    ),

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

        require_incident(
            db,
            incident_id,
        )

        return get_incident_risk_history(
            db,
            incident_id=incident_id,
            offset=offset,
            limit=limit,
        )

    except OperationalError as exc:

        raise HTTPException(
            status_code=503,
            detail=(
                "Risk assessment history database "
                "is temporarily unavailable."
            ),
        ) from exc

    except SQLAlchemyError as exc:

        raise HTTPException(
            status_code=500,
            detail=(
                "Unable to read risk assessment history."
            ),
        ) from exc


# ==========================================
# Create Investigation Note - Stage 8.5.2
# ==========================================

@router.post(
    "/{incident_id}/notes",

    response_model=IncidentInvestigationNoteResponse,

    status_code=status.HTTP_201_CREATED,

    summary="Create investigation note",

    description=(
        "Append an analyst investigation note "
        "to an existing incident. "
        "An optional related security event must "
        "belong to the incident. "
        "The operation does not change incident "
        "status, risk score, or firewall rules."
    ),
)
def create_incident_note(
    data: IncidentInvestigationNoteCreate,

    incident_id: int = Path(
        gt=0,
    ),

    db: Session = Depends(get_db),
):

    try:

        note = create_investigation_note(
            db,

            incident_id=incident_id,

            category=data.category,

            content=data.content,

            related_event_id=data.related_event_id,
        )

        payload = (
            IncidentInvestigationNoteResponse
            .model_validate(note)
        )

        db.commit()

        return payload

    except IncidentNoteError as exc:

        db.rollback()

        status_code = (
            404
            if exc.code == "not_found"
            else 422
        )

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
            detail=(
                "Investigation notes database "
                "is temporarily unavailable."
            ),
        ) from exc

    except SQLAlchemyError as exc:

        db.rollback()

        raise HTTPException(
            status_code=500,
            detail=(
                "Unable to save investigation note."
            ),
        ) from exc


# ==========================================
# Investigation Notes History - Stage 8.5.2
# ==========================================

@router.get(
    "/{incident_id}/notes",

    response_model=IncidentInvestigationNotesPage,

    summary="List investigation notes",

    description=(
        "Retrieve incident investigation notes "
        "with optional category filtering "
        "and pagination. "
        "Notes are ordered from newest to oldest."
    ),
)
def get_incident_notes(
    incident_id: int = Path(
        gt=0,
    ),

    category: NoteCategory | None = None,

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

        return list_investigation_notes(
            db,

            incident_id=incident_id,

            category=category,

            offset=offset,

            limit=limit,
        )

    except IncidentNoteError as exc:

        status_code = (
            404
            if exc.code == "not_found"
            else 422
        )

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
            detail=(
                "Investigation notes database "
                "is temporarily unavailable."
            ),
        ) from exc

    except SQLAlchemyError as exc:

        raise HTTPException(
            status_code=500,
            detail=(
                "Unable to read investigation notes."
            ),
        ) from exc