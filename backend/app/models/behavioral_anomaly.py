from datetime import datetime, timezone

from sqlalchemy import (
    DateTime,
    ForeignKey,
    Integer,
    JSON,
    String,
)

from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base


class BehavioralAnomaly(Base):

    __tablename__ = "behavioral_anomalies"

    fingerprint: Mapped[str] = mapped_column(
        String(64),
        primary_key=True,
    )

    security_event_id: Mapped[int] = mapped_column(
        ForeignKey(
            "security_events.id",
            ondelete="CASCADE",
        ),
        nullable=False,
        unique=True,
        index=True,
    )

    traffic_source: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
        index=True,
    )

    window_start: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        index=True,
    )

    window_end: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )

    baseline_sample_count: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
    )

    findings: Mapped[list[dict]] = mapped_column(
        JSON,
        nullable=False,
    )

    imported_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
