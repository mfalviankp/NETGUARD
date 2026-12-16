from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from app.database.session import get_db
from app.models.incident import Incident
from app.models.foundation import FirewallPolicy, ResponseAction, AuditLog, ThreatIndicator, add_audit
from app.schemas.foundation import PolicyCreate, PolicyUpdate, PolicyResponse, ActionCreate, ActionResponse, AuditResponse, IndicatorCreate, IndicatorResponse

router = APIRouter(tags=["Security Foundation"])


def save_with_audit(db, item, action, resource):
    try:
        db.add(item)
        db.flush()
        add_audit(db, action, resource, item.id)
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="A record with this unique identity already exists") from exc
    db.refresh(item)
    return item


@router.get("/api/firewall/rules", response_model=list[PolicyResponse])
def list_policies(offset: int = Query(0, ge=0), limit: int = Query(100, ge=1, le=500), db: Session = Depends(get_db)):
    return db.scalars(select(FirewallPolicy).order_by(FirewallPolicy.id.desc()).offset(offset).limit(limit)).all()


@router.post("/api/firewall/rules", response_model=PolicyResponse, status_code=201)
def create_policy(data: PolicyCreate, db: Session = Depends(get_db)):
    return save_with_audit(db, FirewallPolicy(**data.model_dump(mode="json")), "policy.created", "firewall_policy")


@router.patch("/api/firewall/rules/{policy_id}", response_model=PolicyResponse)
def update_policy(policy_id: int, data: PolicyUpdate, db: Session = Depends(get_db)):
    policy = db.get(FirewallPolicy, policy_id)
    if policy is None:
        raise HTTPException(status_code=404, detail="Firewall policy not found")
    if policy.enabled != data.enabled:
        policy.enabled = data.enabled
        add_audit(db, "policy.updated", "firewall_policy", policy.id, {"enabled": data.enabled})
        db.commit()
        db.refresh(policy)
    return policy


@router.get("/api/response/actions", response_model=list[ActionResponse])
def list_actions(incident_id: int | None = Query(None, gt=0), offset: int = Query(0, ge=0), limit: int = Query(100, ge=1, le=500), db: Session = Depends(get_db)):
    statement = select(ResponseAction)
    if incident_id is not None:
        statement = statement.where(ResponseAction.incident_id == incident_id)
    return db.scalars(statement.order_by(ResponseAction.id.desc()).offset(offset).limit(limit)).all()


@router.post("/api/response/actions", response_model=ActionResponse, status_code=201)
def simulate_action(data: ActionCreate, db: Session = Depends(get_db)):
    if data.incident_id is not None and db.get(Incident, data.incident_id) is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    if data.policy_id is not None:
        policy = db.get(FirewallPolicy, data.policy_id)
        if policy is None:
            raise HTTPException(status_code=404, detail="Firewall policy not found")
        if not policy.enabled:
            raise HTTPException(status_code=409, detail="Firewall policy is disabled")
        expected = "block" if data.action == "block_ip" else "allow"
        if policy.ip_address != str(data.target_ip) or policy.action != expected:
            raise HTTPException(status_code=422, detail="Action does not match the linked policy")
    action = ResponseAction(**data.model_dump(mode="json"), mode="dry_run", status="simulated")
    return save_with_audit(db, action, "response.simulated", "response_action")


@router.get("/api/logs", response_model=list[AuditResponse])
def list_audit_logs(resource_type: str | None = Query(None, max_length=50), offset: int = Query(0, ge=0), limit: int = Query(100, ge=1, le=500), db: Session = Depends(get_db)):
    statement = select(AuditLog)
    if resource_type:
        statement = statement.where(AuditLog.resource_type == resource_type)
    return db.scalars(statement.order_by(AuditLog.created_at.desc(), AuditLog.id.desc()).offset(offset).limit(limit)).all()


@router.get("/api/threat-intelligence/indicators", response_model=list[IndicatorResponse])
def list_indicators(indicator_type: str | None = Query(None, max_length=20), offset: int = Query(0, ge=0), limit: int = Query(100, ge=1, le=500), db: Session = Depends(get_db)):
    statement = select(ThreatIndicator)
    if indicator_type:
        statement = statement.where(ThreatIndicator.indicator_type == indicator_type)
    return db.scalars(statement.order_by(ThreatIndicator.id.desc()).offset(offset).limit(limit)).all()


@router.post("/api/threat-intelligence/indicators", response_model=IndicatorResponse, status_code=201)
def create_indicator(data: IndicatorCreate, db: Session = Depends(get_db)):
    return save_with_audit(db, ThreatIndicator(**data.model_dump()), "indicator.created", "threat_indicator")
