from datetime import datetime, timezone

from sqlalchemy import CheckConstraint, Column, DateTime, ForeignKey, Integer, String, Table, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.base import Base
from app.models.security_event import SecurityEvent


def utc_now():
    return datetime.now(timezone.utc)


incident_events = Table(
    "incident_events", Base.metadata,
    Column("incident_id", ForeignKey("incidents.id"), primary_key=True),
    Column("event_id", ForeignKey("security_events.id"), primary_key=True),
)


class Incident(Base):
    __tablename__ = "incidents"
    __table_args__ = (
        CheckConstraint("severity IN ('critical', 'high', 'medium', 'low', 'info')", name="ck_incident_severity"),
        CheckConstraint("status IN ('open', 'investigating', 'resolved', 'false_positive')", name="ck_incident_status"),
        CheckConstraint("risk_score >= 0 AND risk_score <= 100", name="ck_incident_risk_score"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    severity: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(30), default="open", nullable=False, index=True)
    risk_score: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    source_ip: Mapped[str | None] = mapped_column(String(45), nullable=True, index=True)
    destination_ip: Mapped[str | None] = mapped_column(String(45), nullable=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False, index=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, onupdate=utc_now, nullable=False)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    events: Mapped[list[SecurityEvent]] = relationship(secondary=incident_events, lazy="selectin", order_by=SecurityEvent.id)

    @property
    def event_ids(self) -> list[int]:
        return [event.id for event in self.events]
