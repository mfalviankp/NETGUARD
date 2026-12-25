import argparse
import json

from dataclasses import asdict
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database.session import (
    DATABASE_PATH,
    SessionLocal,
)

from app.models.security_event import SecurityEvent
from app.models.behavioral_anomaly import BehavioralAnomaly

from app.correlation.event_correlation import (
    CorrelationEvent,
    CorrelationGroup,
    SUPPORTED_SOURCES,
    DEFAULT_WINDOW_SECONDS,
    MAX_CORRELATION_EVENTS,
    correlate_events,
)


class CorrelationQueryLimitError(ValueError):

    pass


def require_utc(value: datetime) -> datetime:

    if (
        not isinstance(value, datetime)
        or value.tzinfo is None
        or value.utcoffset() is None
    ):
        raise ValueError(
            "Timezone-aware datetime is required"
        )

    return value.astimezone(
        timezone.utc
    )


def normalize_database_timestamp(
    value: datetime,
) -> datetime:

    if value.tzinfo is None:

        value = value.replace(
            tzinfo=timezone.utc
        )

    return value.astimezone(
        timezone.utc
    )


def serialize_group(
    group: CorrelationGroup,
) -> dict:

    result = asdict(group)

    for field in (
        "window_start",
        "window_end",
        "first_seen",
        "last_seen",
    ):

        result[field] = (
            result[field].isoformat()
        )

    for field in (
        "event_ids",
        "event_types",
        "destination_ips",
    ):

        result[field] = list(result[field])

    result["risk"]["components"] = list(
        result["risk"]["components"]
    )

    return result


def correlate_security_events(
    db: Session,
    *,
    start_at: datetime,
    end_at: datetime,
    source: str | None = None,
    window_seconds: int = DEFAULT_WINDOW_SECONDS,
    min_events: int = 2,
) -> dict:

    start_at = require_utc(start_at)

    end_at = require_utc(end_at)

    if end_at <= start_at:

        raise ValueError(
            "End time must be after start time"
        )

    if (
        type(window_seconds) is not int
        or not 60 <= window_seconds <= 3600
    ):

        raise ValueError(
            "Invalid correlation window size"
        )

    if (
        type(min_events) is not int
        or not 2 <= min_events <= 100
    ):

        raise ValueError(
            "Invalid minimum event count"
        )

    if source is not None:

        if (
            not isinstance(source, str)
            or source not in SUPPORTED_SOURCES
        ):

            raise ValueError(
                "Unsupported security event source"
            )

    for timestamp in (
        start_at,
        end_at,
    ):

        if (
            timestamp.microsecond != 0
            or int(timestamp.timestamp())
            % window_seconds != 0
        ):

            raise ValueError(
                "Analysis timestamps must align "
                "with correlation window boundaries"
            )

    statement = (
        select(
            SecurityEvent,
            BehavioralAnomaly.traffic_source,
        )
        .outerjoin(
            BehavioralAnomaly,
            BehavioralAnomaly.security_event_id
            == SecurityEvent.id,
        )
        .where(
            SecurityEvent.detected_at >= start_at,
            SecurityEvent.detected_at < end_at,
        )
        .order_by(
            SecurityEvent.detected_at,
            SecurityEvent.id,
        )
        .limit(MAX_CORRELATION_EVENTS + 1)
    )

    if source is not None:

        statement = statement.where(
            SecurityEvent.source == source
        )

    records = db.execute(statement).all()

    if len(records) > MAX_CORRELATION_EVENTS:

        raise CorrelationQueryLimitError(
            "Too many security events. "
            "Select a smaller analysis range."
        )

    events = []

    for record, traffic_source in records:

        dataset_key = (
            traffic_source
            if record.source == "behavioral_anomaly_offline"
            else record.source
        )

        events.append(
            CorrelationEvent(
                event_id=record.id,
                source=record.source,
                event_type=record.event_type,
                severity=record.severity,
                source_ip=record.source_ip,
                destination_ip=record.destination_ip,
                detected_at=normalize_database_timestamp(
                    record.detected_at
                ),
                dataset_key=dataset_key,
            )
        )

    result = correlate_events(
        events,
        window_seconds=window_seconds,
        min_events=min_events,
    )

    return {
        "source": "security_event_database",
        "mode": "preview",
        "analysis_range": {
            "start_at": start_at.isoformat(),
            "end_at": end_at.isoformat(),
            "event_source": source,
        },
        "window_seconds": result["window_seconds"],
        "minimum_events": result["minimum_events"],
        "input_events": result["input_events"],
        "duplicate_events": result["duplicate_events"],
        "skipped_counts": result["skipped_counts"],
        "eligible_events": result["eligible_events"],
        "correlated_events": result["correlated_events"],
        "uncorrelated_events": result["uncorrelated_events"],
        "group_count": result["group_count"],
        "groups": [
            serialize_group(group)
            for group in result["groups"]
        ],
        "limitations": [
            "Offline correlation of stored security records.",
            "Events are grouped by source, dataset, IP and time.",
            "Correlated events do not prove a common attack.",
            "No security event or firewall rule is modified.",
        ],
    }


def main():

    parser = argparse.ArgumentParser(
        description="NETGUARD database correlation preview"
    )

    parser.add_argument(
        "--start-at",
        required=True,
    )

    parser.add_argument(
        "--end-at",
        required=True,
    )

    parser.add_argument(
        "--source",
        choices=sorted(SUPPORTED_SOURCES),
        default=None,
    )

    parser.add_argument(
        "--window-seconds",
        type=int,
        default=DEFAULT_WINDOW_SECONDS,
    )

    parser.add_argument(
        "--min-events",
        type=int,
        default=2,
    )

    args = parser.parse_args()

    if not DATABASE_PATH.is_file():

        parser.error(
            "NETGUARD database not found"
        )

    try:

        start_at = datetime.fromisoformat(
            args.start_at
        )

        end_at = datetime.fromisoformat(
            args.end_at
        )

        with SessionLocal() as db:

            result = correlate_security_events(
                db,
                start_at=start_at,
                end_at=end_at,
                source=args.source,
                window_seconds=args.window_seconds,
                min_events=args.min_events,
            )

        print(
            json.dumps(
                result,
                indent=4,
            )
        )

    except ValueError as exc:

        parser.error(str(exc))


if __name__ == "__main__":

    main()
