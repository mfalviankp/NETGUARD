from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    String,
)

from sqlalchemy.orm import (
    Mapped,
    mapped_column,
)

from app.database.base import Base


class IncidentCorrelationLink(Base):

    __tablename__ = "incident_correlation_links"

    incident_id: Mapped[int] = mapped_column(
        ForeignKey(
            "incidents.id",
            ondelete="RESTRICT",
        ),
        primary_key=True,
    )

    correlation_snapshot_id: Mapped[str] = mapped_column(
        ForeignKey(
            "incident_recommendations.correlation_snapshot_id",
            ondelete="RESTRICT",
        ),
        unique=True,
        nullable=False,
    )

    correlation_fingerprint: Mapped[str] = mapped_column(
        String(64),
        unique=True,
        nullable=False,
    )

    recommendation_id: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        index=True,
    )

    recommendation_type: Mapped[str] = mapped_column(
        String(40),
        nullable=False,
    )

    assessment_scope: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
    )

    is_test_data: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        index=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
