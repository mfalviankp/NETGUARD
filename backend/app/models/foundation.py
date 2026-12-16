from datetime import datetime, timezone
from sqlalchemy import event, inspect, Boolean, CheckConstraint, DateTime, ForeignKey, Integer, JSON, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, Session, mapped_column
from app.database.base import Base


def utc_now():
    return datetime.now(timezone.utc)


class FirewallPolicy(Base):
    __tablename__ = "firewall_policies"
    __table_args__ = (
        CheckConstraint("action IN ('allow', 'block')", name="ck_policy_action"),
        CheckConstraint("protocol IN ('any', 'tcp', 'udp', 'icmp')", name="ck_policy_protocol"),
        CheckConstraint("port IS NULL OR (port >= 1 AND port <= 65535)", name="ck_policy_port"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(150), unique=True, nullable=False)
    action: Mapped[str] = mapped_column(String(20), nullable=False)
    ip_address: Mapped[str] = mapped_column(String(45), nullable=False, index=True)
    protocol: Mapped[str] = mapped_column(String(10), default="any", nullable=False)
    port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)


class ResponseAction(Base):
    __tablename__ = "response_actions"
    __table_args__ = (
        CheckConstraint("action IN ('block_ip', 'unblock_ip')", name="ck_response_action"),
        CheckConstraint("mode = 'dry_run' AND status = 'simulated'", name="ck_response_simulation_only"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    incident_id: Mapped[int | None] = mapped_column(ForeignKey("incidents.id"), nullable=True, index=True)
    policy_id: Mapped[int | None] = mapped_column(ForeignKey("firewall_policies.id"), nullable=True)
    action: Mapped[str] = mapped_column(String(30), nullable=False)
    target_ip: Mapped[str] = mapped_column(String(45), nullable=False, index=True)
    mode: Mapped[str] = mapped_column(String(20), default="dry_run", nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="simulated", nullable=False)
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)


class AuditLog(Base):
    __tablename__ = "audit_logs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    actor: Mapped[str] = mapped_column(String(50), default="local", nullable=False)
    action: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    resource_type: Mapped[str] = mapped_column(String(50), nullable=False, index=True)
    resource_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    details: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False, index=True)


def add_audit(db, action, resource_type, resource_id=None, details=None):
    db.add(AuditLog(actor="local", action=action, resource_type=resource_type, resource_id=resource_id, details=details or {}))


class ThreatIndicator(Base):
    __tablename__ = "threat_indicators"
    __table_args__ = (
        UniqueConstraint("indicator_type", "value", name="uq_indicator_type_value"),
        CheckConstraint("indicator_type IN ('ip', 'domain', 'sha256')", name="ck_indicator_type"),
        CheckConstraint("reputation IN ('malicious', 'suspicious', 'benign', 'unknown')", name="ck_indicator_reputation"),
        CheckConstraint("confidence >= 0 AND confidence <= 100", name="ck_indicator_confidence"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    indicator_type: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    value: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    reputation: Mapped[str] = mapped_column(String(20), default="unknown", nullable=False)
    confidence: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    source: Mapped[str] = mapped_column(String(100), default="manual", nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)


@event.listens_for(Session, "after_flush")
def audit_inventory_changes(session, _context):
    from app.models.asset import Asset
    from app.models.incident import Incident
    from app.models.security_event import SecurityEvent
    from app.models.traffic_flow import TrafficFlow
    kinds = {Asset: "asset", Incident: "incident", SecurityEvent: "security_event", TrafficFlow: "traffic_flow"}
    for entity in list(session.new) + list(session.dirty):
        kind = kinds.get(type(entity))
        if kind is None:
            continue
        if entity in session.new:
            add_audit(session, kind + ".created", kind, entity.id)
        elif session.is_modified(entity, include_collections=False):
            details = {}
            if isinstance(entity, Incident):
                history = inspect(entity).attrs.status.history
                if not history.has_changes():
                    continue
                details = {"status": entity.status}
            add_audit(session, kind + ".updated", kind, entity.id, details)
