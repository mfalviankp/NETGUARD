from datetime import datetime, timezone

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
)

from sqlalchemy.orm import (
    Mapped,
    mapped_column,
)

from app.database.base import Base


class IncidentInvestigationNote(Base):

    __tablename__ = "incident_investigation_notes"

    __table_args__ = (
        CheckConstraint(
            "category IN ("
            "'observation', "
            "'evidence', "
            "'analysis', "
            "'decision', "
            "'follow_up'"
            ")",
            name="ck_investigation_note_category",
        ),

        CheckConstraint(
            "length(content) BETWEEN 1 AND 4000",
            name="ck_investigation_note_content",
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

    category: Mapped[str] = mapped_column(
        String(30),
        nullable=False,
        index=True,
    )

    content: Mapped[str] = mapped_column(
        Text,
        nullable=False,
    )

    actor: Mapped[str] = mapped_column(
        String(50),
        default="local",
        nullable=False,
    )

    related_event_id: Mapped[int | None] = mapped_column(
        ForeignKey(
            "security_events.id",
            ondelete="RESTRICT",
        ),
        nullable=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(
            timezone.utc
        ),
        nullable=False,
        index=True,
    )