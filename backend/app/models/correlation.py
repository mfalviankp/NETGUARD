from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Integer,
    JSON,
    String,
)

from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base


class CorrelationRecord(Base):

    __tablename__ = "correlation_groups"

    __table_args__ = (
        CheckConstraint(
            "risk_score BETWEEN 0 AND 100",
            name="ck_correlation_risk_score",
        ),
        CheckConstraint(
            "event_count >= 2",
            name="ck_correlation_event_count",
        ),
    )

    snapshot_id: Mapped[str] = mapped_column(
        String(64),
        primary_key=True,
    )

    fingerprint: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        index=True,
    )

    source: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
        index=True,
    )

    dataset_key: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
    )

    assessment_scope: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
    )

    source_ip: Mapped[str] = mapped_column(
        String(45),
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

    event_count: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
    )

    risk_score: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
    )

    risk_level: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
        index=True,
    )

    details: Mapped[dict] = mapped_column(
        JSON,
        nullable=False,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
        index=True,
    )


class CorrelationEventLink(Base):

    __tablename__ = "correlation_group_events"

    correlation_snapshot_id: Mapped[str] = mapped_column(
        ForeignKey(
            "correlation_groups.snapshot_id",
            ondelete="CASCADE",
        ),
        primary_key=True,
    )

    security_event_id: Mapped[int] = mapped_column(
        ForeignKey(
            "security_events.id",
            ondelete="RESTRICT",
        ),
        primary_key=True,
        index=True,
    )


class IncidentRecommendationRecord(Base):

    __tablename__ = "incident_recommendations"

    correlation_snapshot_id: Mapped[str] = mapped_column(
        ForeignKey(
            "correlation_groups.snapshot_id",
            ondelete="CASCADE",
        ),
        primary_key=True,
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

    review_status: Mapped[str] = mapped_column(
        String(30),
        default="pending_review",
        nullable=False,
        index=True,
    )

    risk_score: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
    )

    risk_level: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
    )

    is_test_data: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
    )

    details: Mapped[dict] = mapped_column(
        JSON,
        nullable=False,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
