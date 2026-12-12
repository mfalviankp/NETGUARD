from datetime import datetime, timezone

from sqlalchemy import DateTime, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base


class Asset(Base):

    __tablename__ = "assets"

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
        index=True,
    )

    ip_address: Mapped[str] = mapped_column(
        String(45),
        unique=True,
        nullable=False,
        index=True,
    )

    mac_address: Mapped[str | None] = mapped_column(
        String(17),
        nullable=True,
        index=True,
    )

    hostname: Mapped[str | None] = mapped_column(
        String(255),
        nullable=True,
    )

    vendor: Mapped[str | None] = mapped_column(
        String(150),
        nullable=True,
    )

    device_type: Mapped[str] = mapped_column(
        String(50),
        default="unknown",
        nullable=False,
    )

    status: Mapped[str] = mapped_column(
        String(20),
        default="unknown",
        nullable=False,
    )

    risk_score: Mapped[int | None] = mapped_column(
        Integer,
        nullable=True,
        default=None,
    )

    source: Mapped[str] = mapped_column(
        String(50),
        default="manual",
        nullable=False,
    )

    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    last_seen: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )