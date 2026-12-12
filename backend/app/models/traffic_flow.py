from datetime import datetime, timezone

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    Integer,
    String,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base


class TrafficFlow(Base):

    __tablename__ = "traffic_flows"

    __table_args__ = (
        CheckConstraint(
            "bytes_count >= 0",
            name="ck_traffic_bytes",
        ),
        CheckConstraint(
            "packets_count >= 0",
            name="ck_traffic_packets",
        ),
        CheckConstraint(
            "ended_at >= started_at",
            name="ck_traffic_duration",
        ),
    )

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
        index=True,
    )

    source_ip: Mapped[str] = mapped_column(
        String(45),
        nullable=False,
        index=True,
    )

    destination_ip: Mapped[str] = mapped_column(
        String(45),
        nullable=False,
        index=True,
    )

    source_port: Mapped[int | None] = mapped_column(
        Integer,
        nullable=True,
    )

    destination_port: Mapped[int | None] = mapped_column(
        Integer,
        nullable=True,
    )

    protocol: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
        index=True,
    )

    bytes_count: Mapped[int] = mapped_column(
        BigInteger,
        nullable=False,
        default=0,
    )

    packets_count: Mapped[int] = mapped_column(
        BigInteger,
        nullable=False,
        default=0,
    )

    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        index=True,
    )

    ended_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )

    source: Mapped[str] = mapped_column(
        String(50),
        default="manual_test",
        nullable=False,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )