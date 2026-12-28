from dataclasses import dataclass
from ipaddress import ip_address

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.correlation import (
    CorrelationRecord,
    CorrelationEventLink,
    IncidentRecommendationRecord,
)

from app.models.incident import Incident

from app.models.incident_correlation import (
    IncidentCorrelationLink,
)

from app.models.security_event import SecurityEvent


VALID_SEVERITIES = {
    "info",
    "low",
    "medium",
    "high",
    "critical",
}

LAB_SOURCES = {
    "manual_test",
    "synthetic_pcap",
    "behavioral_anomaly_offline",
    "suricata_eve_offline",
}


class IncidentCreationError(Exception):

    def __init__(
        self,
        code: str,
        message: str,
    ):

        self.code = code

        super().__init__(message)


@dataclass
class IncidentCreationResult:

    incident: Incident

    link: IncidentCorrelationLink

    created: bool


def normalize_ip(value):

    if value is None:
        return None

    try:

        return str(ip_address(value))

    except ValueError as exc:

        raise IncidentCreationError(
            "invalid_evidence",
            "Invalid IP address in correlation evidence.",
        ) from exc


def validate_event_ids(value):

    if not isinstance(value, list):

        raise IncidentCreationError(
            "invalid_evidence",
            "Invalid correlation event list.",
        )

    if any(
        type(item) is not int or item <= 0
        for item in value
    ):

        raise IncidentCreationError(
            "invalid_evidence",
            "Invalid security event identifiers.",
        )

    if len(value) != len(set(value)):

        raise IncidentCreationError(
            "invalid_evidence",
            "Duplicate security event identifiers.",
        )

    return set(value)


def validate_recommendation(
    group: CorrelationRecord,
    recommendation: IncidentRecommendationRecord,
):

    if recommendation.review_status != "pending_review":

        raise IncidentCreationError(
            "invalid_review_status",
            "Recommendation is not pending review.",
        )

    if (
        group.risk_score != recommendation.risk_score
        or group.risk_level != recommendation.risk_level
    ):

        raise IncidentCreationError(
            "invalid_risk",
            "Recommendation risk does not match its correlation snapshot.",
        )

    expected_level = (
        "critical"
        if group.risk_score >= 80
        else "high"
    )

    if (
        not 60 <= group.risk_score <= 100
        or group.risk_level != expected_level
    ):

        raise IncidentCreationError(
            "invalid_risk",
            "Recommendation does not meet the incident review threshold.",
        )

    if group.assessment_scope == "lab_or_synthetic":

        if (
            group.source not in LAB_SOURCES
            or recommendation.recommendation_type != "lab_review"
            or not recommendation.is_test_data
        ):

            raise IncidentCreationError(
                "invalid_scope",
                "Laboratory recommendation provenance is inconsistent.",
            )

    elif group.assessment_scope == "offline_alert_review":

        if (
            group.source != "suricata_eve_offline"
            or recommendation.recommendation_type != "incident_review"
            or recommendation.is_test_data
        ):

            raise IncidentCreationError(
                "invalid_scope",
                "Offline alert recommendation provenance is inconsistent.",
            )

    else:

        raise IncidentCreationError(
            "invalid_scope",
            "Unsupported incident assessment scope.",
        )


def load_correlation_events(
    db: Session,
    group: CorrelationRecord,
):

    if not 2 <= group.event_count <= 500:

        raise IncidentCreationError(
            "invalid_evidence",
            "Incident requires between 2 and 500 related events.",
        )

    events = list(
        db.scalars(
            select(SecurityEvent)
            .join(
                CorrelationEventLink,
                CorrelationEventLink.security_event_id
                == SecurityEvent.id,
            )
            .where(
                CorrelationEventLink.correlation_snapshot_id
                == group.snapshot_id
            )
            .order_by(SecurityEvent.id)
        ).all()
    )

    event_ids = {
        event.id
        for event in events
    }

    expected_ids = validate_event_ids(
        group.details.get("event_ids")
    )

    if (
        len(events) != group.event_count
        or event_ids != expected_ids
    ):

        raise IncidentCreationError(
            "invalid_evidence",
            "Saved evidence does not match the correlation snapshot.",
        )

    source_ip = normalize_ip(group.source_ip)

    for event in events:

        if event.source != group.source:

            raise IncidentCreationError(
                "invalid_evidence",
                "Security event source does not match the snapshot.",
            )

        if normalize_ip(event.source_ip) != source_ip:

            raise IncidentCreationError(
                "invalid_evidence",
                "Security event IP does not match the snapshot.",
            )

    return events


def create_incident_from_recommendation(
    db: Session,
    *,
    snapshot_id: str,
) -> IncidentCreationResult:

    group = db.get(
        CorrelationRecord,
        snapshot_id,
    )

    if group is None:

        raise IncidentCreationError(
            "not_found",
            "Correlation snapshot not found.",
        )

    recommendation = db.get(
        IncidentRecommendationRecord,
        snapshot_id,
    )

    if recommendation is None:

        raise IncidentCreationError(
            "not_found",
            "Incident recommendation not found.",
        )

    existing_link = db.scalar(
        select(IncidentCorrelationLink)
        .where(
            IncidentCorrelationLink.correlation_fingerprint
            == group.fingerprint
        )
    )

    if existing_link is not None:

        incident = db.get(
            Incident,
            existing_link.incident_id,
        )

        if incident is None:

            raise IncidentCreationError(
                "invalid_evidence",
                "Existing incident reference is unavailable.",
            )

        return IncidentCreationResult(
            incident=incident,
            link=existing_link,
            created=False,
        )

    latest_snapshot = db.scalar(
        select(CorrelationRecord.snapshot_id)
        .where(
            CorrelationRecord.fingerprint
            == group.fingerprint
        )
        .order_by(
            CorrelationRecord.created_at.desc(),
            CorrelationRecord.snapshot_id.desc(),
        )
        .limit(1)
    )

    if latest_snapshot != group.snapshot_id:

        raise IncidentCreationError(
            "stale_snapshot",
            "Create incidents from the latest saved correlation snapshot.",
        )

    validate_recommendation(
        group,
        recommendation,
    )

    events = load_correlation_events(
        db,
        group,
    )

    expected_recommendation_ids = validate_event_ids(
        recommendation.details.get("event_ids")
    )

    if expected_recommendation_ids != {
        event.id for event in events
    }:

        raise IncidentCreationError(
            "invalid_evidence",
            "Recommendation evidence does not match the snapshot.",
        )

    severity = group.details.get(
        "highest_severity"
    )

    if severity not in VALID_SEVERITIES:

        raise IncidentCreationError(
            "invalid_evidence",
            "Invalid incident severity.",
        )

    raw_title = recommendation.details.get(
        "title"
    )

    if (
        not isinstance(raw_title, str)
        or not raw_title.strip()
    ):

        raise IncidentCreationError(
            "invalid_evidence",
            "Recommendation title is unavailable.",
        )

    description = recommendation.details.get(
        "description",
        "",
    )

    if not isinstance(description, str):

        raise IncidentCreationError(
            "invalid_evidence",
            "Invalid recommendation description.",
        )

    if recommendation.is_test_data:

        title = f"[LAB] {raw_title.strip()}"

        scope_note = (
            "Laboratory or synthetic investigation. "
            "This incident is not a confirmed operational attack."
        )

    else:

        title = f"[REVIEW] {raw_title.strip()}"

        scope_note = (
            "Offline security alert investigation. "
            "Analyst verification is required before confirming an attack."
        )

    destination_ips = {
        normalize_ip(event.destination_ip)
        for event in events
        if event.destination_ip is not None
    }

    destination_ip = (
        next(iter(destination_ips))
        if len(destination_ips) == 1
        else None
    )

    incident = Incident(
        title=title[:255],
        description=(
            f"{scope_note}\n\n{description}"
        )[:4000],
        severity=severity,
        risk_score=group.risk_score,
        status="open",
        source_ip=normalize_ip(group.source_ip),
        destination_ip=destination_ip,
        events=events,
    )

    db.add(incident)

    db.flush()

    link = IncidentCorrelationLink(
        incident_id=incident.id,
        correlation_snapshot_id=group.snapshot_id,
        correlation_fingerprint=group.fingerprint,
        recommendation_id=recommendation.recommendation_id,
        recommendation_type=recommendation.recommendation_type,
        assessment_scope=group.assessment_scope,
        is_test_data=recommendation.is_test_data,
    )

    db.add(link)

    db.flush()

    return IncidentCreationResult(
        incident=incident,
        link=link,
        created=True,
    )
