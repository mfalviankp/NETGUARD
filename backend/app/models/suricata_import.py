from datetime import datetime, timezone

from sqlalchemy import (
    DateTime,
    ForeignKey,
    Integer,
    String
)

from sqlalchemy.orm import (
    Mapped,
    mapped_column
)

from app.database.base import Base


class SuricataImportedAlert(Base):

    __tablename__ = "suricata_imported_alerts"

    fingerprint: Mapped[str] = mapped_column(
        String(64),
        primary_key=True
    )

    security_event_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey(
            "security_events.id",
            ondelete="CASCADE"
        ),
        nullable=False,
        unique=True,
        index=True
    )

    imported_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False
    )
