from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Query,
    status,
)

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.security_event import SecurityEvent
from app.schemas.security_event import (
    Severity,
    SecurityEventCreate,
    SecurityEventResponse,
)


router = APIRouter(
    prefix="/api/security/events",
    tags=["Security Events"],
)


# Get all security events
@router.get(
    "",
    response_model=list[SecurityEventResponse],
)
def get_security_events(
    severity: Severity | None = None,
    offset: int = Query(default=0, ge=0),
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
):

    statement = select(SecurityEvent)

    if severity is not None:
        statement = statement.where(
            SecurityEvent.severity == severity
        )

    statement = (
        statement
        .order_by(
            SecurityEvent.detected_at.desc(),
            SecurityEvent.id.desc(),
        )
        .offset(offset)
        .limit(limit)
    )

    events = db.scalars(statement).all()

    return events


# Get security event statistics
@router.get("/summary")
def get_security_event_summary(
    db: Session = Depends(get_db),
):

    statement = (
        select(
            SecurityEvent.severity,
            func.count(SecurityEvent.id),
        )
        .group_by(SecurityEvent.severity)
    )

    results = db.execute(statement).all()

    counts = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "info": 0,
    }

    for severity, count in results:
        counts[severity] = count

    return {
        "total_events": sum(counts.values()),
        "severity_counts": counts,
    }


# Get security event by ID
@router.get(
    "/{event_id}",
    response_model=SecurityEventResponse,
)
def get_security_event(
    event_id: int,
    db: Session = Depends(get_db),
):

    event = db.get(
        SecurityEvent,
        event_id,
    )

    if event is None:
        raise HTTPException(
            status_code=404,
            detail="Security event not found",
        )

    return event


# Register synthetic security event
@router.post(
    "",
    response_model=SecurityEventResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_security_event(
    event_data: SecurityEventCreate,
    db: Session = Depends(get_db),
):

    event = SecurityEvent(
        title=event_data.title,
        description=event_data.description,
        event_type=event_data.event_type,
        severity=event_data.severity,
        source_ip=(
            str(event_data.source_ip)
            if event_data.source_ip is not None
            else None
        ),
        destination_ip=(
            str(event_data.destination_ip)
            if event_data.destination_ip is not None
            else None
        ),
        source_port=event_data.source_port,
        destination_port=event_data.destination_port,
        protocol=(
            event_data.protocol.upper()
            if event_data.protocol
            else None
        ),
        signature_id=event_data.signature_id,
        signature=event_data.signature,
        source="manual_test",
        status="new",
        risk_score=None,
    )

    db.add(event)
    db.commit()
    db.refresh(event)

    return event