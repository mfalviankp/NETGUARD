from datetime import datetime, timezone

from sqlalchemy import (
    BigInteger,
    DateTime,
    Integer,
    String,
)

from sqlalchemy.orm import (
    Mapped,
    mapped_column,
)

from app.database.base import Base


class TrafficCaptureImport(Base):

    __tablename__ = "traffic_capture_imports"

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
    )

    sha256: Mapped[str] = mapped_column(
        String(64),
        unique=True,
        index=True,
        nullable=False,
    )

    source: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
    )

    imported_flows: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
    )

    accepted_packets: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
    )

    ignored_packets: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
    )

    total_bytes: Mapped[int] = mapped_column(
        BigInteger,
        nullable=False,
    )

    imported_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
