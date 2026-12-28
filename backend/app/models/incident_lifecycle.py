from datetime import datetime, timezone

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Integer,
    String,
)

from sqlalchemy.orm import (
    Mapped,
    mapped_column,
)

from app.database.base import Base


class IncidentStatusHistory(Base):

    __tablename__ = "incident_status_history"

    __table_args__ = (
        CheckConstraint(
            "from_status IN ('open', 'investigating', 'resolved', 'false_positive')",
            name="ck_incident_history_from_status",
        ),
        CheckConstraint(
            "to_status IN ('open', 'investigating', 'resolved', 'false_positive')",
            name="ck_incident_history_to_status",
        ),
        CheckConstraint(
            "from_status <> to_status",
            name="ck_incident_history_status_changed",
        ),
        CheckConstraint(
            "transition_type IN ('triage', 'return_to_open', 'resolve', 'dismiss', 'reopen')",
            name="ck_incident_history_transition_type",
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

    from_status: Mapped[str] = mapped_column(
        String(30),
        nullable=False,
    )

    to_status: Mapped[str] = mapped_column(
        String(30),
        nullable=False,
    )

    transition_type: Mapped[str] = mapped_column(
        String(30),
        nullable=False,
    )

    reason: Mapped[str | None] = mapped_column(
        String(1000),
        nullable=True,
    )

    actor: Mapped[str] = mapped_column(
        String(50),
        default="local",
        nullable=False,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
        index=True,
    )
