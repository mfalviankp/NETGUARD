import hashlib
import json

from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from collections import defaultdict
from collections.abc import Iterable

from app.correlation.risk_scoring import (
    SEVERITY_WEIGHTS,
    RiskContext,
    RiskScoreResult,
    calculate_risk_score,
    classify_assessment_scope,
)


CORRELATION_VERSION = 1
DEFAULT_WINDOW_SECONDS = 300
MAX_CORRELATION_EVENTS = 10000


SUPPORTED_SOURCES = {
    "manual_test",
    "synthetic_pcap",
    "suricata_eve_offline",
    "behavioral_anomaly_offline",
}


@dataclass(frozen=True)
class CorrelationEvent:

    event_id: int
    source: str
    event_type: str
    severity: str
    source_ip: str | None
    detected_at: datetime
    destination_ip: str | None = None
    dataset_key: str | None = None


@dataclass(frozen=True)
class CorrelationGroup:

    fingerprint: str
    source: str
    dataset_key: str
    assessment_scope: str
    source_ip: str
    window_start: datetime
    window_end: datetime
    first_seen: datetime
    last_seen: datetime
    event_count: int
    event_ids: tuple[int, ...]
    event_types: tuple[str, ...]
    destination_ips: tuple[str, ...]
    highest_severity: str
    risk: RiskScoreResult


def normalize_event(
    event: CorrelationEvent,
) -> tuple[CorrelationEvent | None, str | None]:

    if (
        type(event.event_id) is not int
        or event.event_id <= 0
    ):
        return None, "invalid_event"

    if (
        not isinstance(event.source, str)
        or event.source not in SUPPORTED_SOURCES
    ):
        return None, "unsupported_source"

    if (
        not isinstance(event.severity, str)
        or event.severity not in SEVERITY_WEIGHTS
    ):
        return None, "invalid_event"

    if (
        not isinstance(event.event_type, str)
        or not event.event_type.strip()
    ):
        return None, "invalid_event"

    if event.source_ip is None:
        return None, "missing_source_ip"

    if (
        not isinstance(event.detected_at, datetime)
        or event.detected_at.tzinfo is None
        or event.detected_at.utcoffset() is None
    ):
        return None, "invalid_event"

    try:

        source_ip = str(
            ip_address(event.source_ip)
        )

        destination_ip = (
            str(ip_address(event.destination_ip))
            if event.destination_ip is not None
            else None
        )

    except (ValueError, TypeError):

        return None, "invalid_event"

    if event.dataset_key is not None:

        if (
            not isinstance(event.dataset_key, str)
            or not event.dataset_key.strip()
        ):
            return None, "invalid_event"

    if event.source == "behavioral_anomaly_offline":

        if event.dataset_key not in {
            "manual_test",
            "synthetic_pcap",
        }:
            return None, "missing_behavioral_dataset"

    dataset_key = (
        event.dataset_key
        if event.dataset_key is not None
        else event.source
    )

    normalized = replace(
        event,
        source_ip=source_ip,
        destination_ip=destination_ip,
        dataset_key=dataset_key,
        detected_at=event.detected_at.astimezone(
            timezone.utc
        ),
    )

    return normalized, None


def get_window_start(
    timestamp: datetime,
    window_seconds: int,
) -> datetime:

    bucket = int(
        timestamp.timestamp() // window_seconds
    )

    return datetime.fromtimestamp(
        bucket * window_seconds,
        tz=timezone.utc,
    )


def create_group_fingerprint(
    *,
    source: str,
    dataset_key: str,
    assessment_scope: str,
    source_ip: str,
    window_start: datetime,
    window_seconds: int,
) -> str:

    payload = {
        "version": CORRELATION_VERSION,
        "source": source,
        "dataset_key": dataset_key,
        "assessment_scope": assessment_scope,
        "source_ip": source_ip,
        "window_start": window_start.isoformat(),
        "window_seconds": window_seconds,
    }

    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
    )

    return hashlib.sha256(
        canonical.encode("utf-8")
    ).hexdigest()


def correlate_events(
    events: Iterable[CorrelationEvent],
    *,
    window_seconds: int = DEFAULT_WINDOW_SECONDS,
    min_events: int = 2,
) -> dict:

    if (
        type(window_seconds) is not int
        or not 60 <= window_seconds <= 3600
    ):
        raise ValueError(
            "Correlation window must be between 60 and 3600 seconds"
        )

    if (
        type(min_events) is not int
        or not 2 <= min_events <= 100
    ):
        raise ValueError(
            "Minimum events must be between 2 and 100"
        )

    seen = {}
    buckets = defaultdict(list)

    input_count = 0
    duplicate_count = 0
    eligible_count = 0

    skipped_counts = {
        "invalid_event": 0,
        "unsupported_source": 0,
        "missing_source_ip": 0,
        "missing_behavioral_dataset": 0,
    }

    for event in events:

        input_count += 1

        if input_count > MAX_CORRELATION_EVENTS:

            raise ValueError(
                "Correlation input limit exceeded"
            )

        normalized, reason = normalize_event(event)

        if normalized is None:

            skipped_counts[reason] += 1

            continue

        existing = seen.get(
            normalized.event_id
        )

        if existing is not None:

            if existing != normalized:

                raise ValueError(
                    f"Conflicting event ID: {normalized.event_id}"
                )

            duplicate_count += 1

            continue

        seen[normalized.event_id] = normalized

        scope = classify_assessment_scope(
            normalized.source,
            normalized.event_type,
        )

        window_start = get_window_start(
            normalized.detected_at,
            window_seconds,
        )

        key = (
            normalized.source,
            normalized.dataset_key,
            scope,
            normalized.source_ip,
            window_start,
        )

        buckets[key].append(normalized)

        eligible_count += 1

    groups = []

    for key, members in buckets.items():

        if len(members) < min_events:
            continue

        (
            source,
            dataset_key,
            scope,
            source_ip,
            window_start,
        ) = key

        members = sorted(
            members,
            key=lambda member: (
                member.detected_at,
                member.event_id,
            ),
        )

        highest = max(
            members,
            key=lambda member: (
                SEVERITY_WEIGHTS[member.severity]
            ),
        )

        risk = calculate_risk_score(
            severity=highest.severity,
            source=highest.source,
            event_type=highest.event_type,
            context=RiskContext(
                related_event_count=len(members) - 1,
            ),
        )

        fingerprint = create_group_fingerprint(
            source=source,
            dataset_key=dataset_key,
            assessment_scope=scope,
            source_ip=source_ip,
            window_start=window_start,
            window_seconds=window_seconds,
        )

        groups.append(
            CorrelationGroup(
                fingerprint=fingerprint,
                source=source,
                dataset_key=dataset_key,
                assessment_scope=scope,
                source_ip=source_ip,
                window_start=window_start,
                window_end=(
                    window_start
                    + timedelta(seconds=window_seconds)
                ),
                first_seen=members[0].detected_at,
                last_seen=members[-1].detected_at,
                event_count=len(members),
                event_ids=tuple(
                    member.event_id
                    for member in members
                ),
                event_types=tuple(sorted({
                    member.event_type
                    for member in members
                })),
                destination_ips=tuple(sorted({
                    member.destination_ip
                    for member in members
                    if member.destination_ip is not None
                })),
                highest_severity=highest.severity,
                risk=risk,
            )
        )

    groups.sort(
        key=lambda group: (
            group.window_start,
            group.source,
            group.dataset_key,
            group.source_ip,
            group.assessment_scope,
        )
    )

    correlated_count = sum(
        group.event_count
        for group in groups
    )

    return {
        "window_seconds": window_seconds,
        "minimum_events": min_events,
        "input_events": input_count,
        "duplicate_events": duplicate_count,
        "skipped_counts": skipped_counts,
        "eligible_events": eligible_count,
        "correlated_events": correlated_count,
        "uncorrelated_events": (
            eligible_count - correlated_count
        ),
        "group_count": len(groups),
        "groups": groups,
    }
