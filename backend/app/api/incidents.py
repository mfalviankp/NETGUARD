from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.incident import Incident
from app.models.security_event import SecurityEvent
from app.schemas.incident import IncidentCreate, IncidentResponse, IncidentStatus, IncidentStatusUpdate
from app.schemas.security_event import Severity, SecurityEventResponse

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


@router.patch("/{incident_id}/status", response_model=IncidentResponse)
def update_incident_status(incident_id: int, data: IncidentStatusUpdate, db: Session = Depends(get_db)):
    incident = require_incident(db, incident_id)
    if incident.status != data.status:
        now = datetime.now(timezone.utc)
        incident.status = data.status
        incident.updated_at = now
        incident.resolved_at = now if data.status in {"resolved", "false_positive"} else None
        db.commit()
        db.refresh(incident)
    return incident
