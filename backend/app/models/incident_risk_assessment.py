from datetime import datetime, timezone

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Integer,
    JSON,
    String,
    UniqueConstraint,
)

from sqlalchemy.orm import (
    Mapped,
    mapped_column,
)

from app.database.base import Base


class IncidentRiskAssessmentSnapshot(Base):

    __tablename__ = "incident_risk_assessments"

    __table_args__ = (
        UniqueConstraint(
            "incident_id",
            "fingerprint",
            name="uq_incident_risk_fingerprint",
        ),

        CheckConstraint(
            "length(fingerprint) = 64",
            name="ck_incident_risk_fingerprint",
        ),
    )

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
    )

    incident_id: Mapped[int] = mapped_column(
        ForeignKey(
            "incidents.id",
            ondelete="RESTRICT",
        ),
        nullable=False,
        index=True,
    )

    fingerprint: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
    )

    assessment: Mapped[dict] = mapped_column(
        JSON,
        nullable=False,
    )

    evidence: Mapped[list[dict]] = mapped_column(
        JSON,
        nullable=False,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),

        default=lambda: datetime.now(
            timezone.utc
        ),

        nullable=False,
        index=True,
    )