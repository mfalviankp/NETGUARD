from collections import Counter
from dataclasses import asdict
from ipaddress import ip_address
from typing import Any

from app.correlation.risk_scoring import (
    SEVERITY_WEIGHTS,
    RiskContext,
    calculate_risk_score,
    classify_risk_level,
)

from app.models.incident import Incident
from app.models.security_event import SecurityEvent


ASSESSMENT_VERSION = 1


RELATED_EVENT_SOURCES = {
    "manual_test",
    "synthetic_pcap",
    "suricata_eve_offline",
}


LIMITATIONS = (
    "Assessment uses stored incident-linked security events.",
    "Linked records do not establish a common attack.",
    "Different origins and assessment scopes are not combined for related-event bonuses.",
    "Behavioral records without dataset provenance do not receive related-event bonuses.",
    "Existing stored event scores are not reused to prevent double counting.",
    "Threat intelligence matching is not performed.",
    "No incident fields or firewall rules are modified.",
)


def validate_identifier(
    value: int,
    name: str,
) -> None:

    if type(value) is not int or value <= 0:
        raise ValueError(
            f"{name} must be a positive integer"
        )


def evidence_identity(
    event: SecurityEvent,
) -> tuple:

    return (
        event.severity,
        event.source,
        event.event_type,
        event.source_ip,
    )


def unique_events(
    events: list[SecurityEvent],
) -> list[SecurityEvent]:

    unique: dict[int, SecurityEvent] = {}

    for event in events:

        validate_identifier(
            event.id,
            "Security event ID",
        )

        existing = unique.get(event.id)

        if existing is not None:

            if (
                evidence_identity(existing)
                != evidence_identity(event)
            ):
                raise ValueError(
                    "Conflicting security event records "
                    f"for event ID {event.id}"
                )

            continue

        unique[event.id] = event

    return [
        unique[event_id]
        for event_id in sorted(unique)
    ]


def related_group_key(
    event: SecurityEvent,
    assessment_scope: str,
) -> tuple[str, str, str] | None:

    if event.source not in RELATED_EVENT_SOURCES:

        return None

    if not event.source_ip:

        return None

    try:

        normalized_ip = str(
            ip_address(event.source_ip)
        )

    except ValueError:

        return None

    return (
        event.source,
        assessment_scope,
        normalized_ip,
    )


def assess_incident_risk(
    incident: Incident,
) -> dict[str, Any]:

    validate_identifier(
        incident.id,
        "Incident ID",
    )

    current_score = incident.risk_score

    current_level = classify_risk_level(
        current_score
    )

    if incident.severity not in SEVERITY_WEIGHTS:

        raise ValueError(
            "Unsupported incident severity"
        )

    events = unique_events(
        incident.events
    )

    source_counts = Counter(
        event.source
        for event in events
    )

    base_scores = {
        event.id: calculate_risk_score(
            severity=event.severity,
            source=event.source,
            event_type=event.event_type,
        )
        for event in events
    }

    scope_counts = Counter(
        result.assessment_scope
        for result in base_scores.values()
    )

    # Determine incident-wide evidence provenance.

    if not scope_counts:

        assessment_scope = "no_linked_evidence"
        is_test_data = None

    elif len(scope_counts) > 1:

        assessment_scope = "mixed_provenance"
        is_test_data = None

    else:

        assessment_scope = next(
            iter(scope_counts)
        )

        if assessment_scope == "lab_or_synthetic":

            is_test_data = True

        elif assessment_scope == "offline_alert_review":

            is_test_data = False

        else:

            is_test_data = None

    response: dict[str, Any] = {
        "schema_version": ASSESSMENT_VERSION,
        "source": "incident_linked_security_events",
        "mode": "preview",

        "incident_id": incident.id,
        "incident_status": incident.status,

        "current_severity": incident.severity,
        "current_risk_score": current_score,
        "current_risk_level": current_level,

        "evidence_count": len(events),

        "evidence_event_ids": [
            event.id
            for event in events
        ],

        "duplicate_events": (
            len(incident.events) - len(events)
        ),

        "source_counts": dict(
            sorted(source_counts.items())
        ),

        "scope_counts": dict(
            sorted(scope_counts.items())
        ),

        "assessment_scope": assessment_scope,
        "is_test_data": is_test_data,

        "contains_test_data": (
            scope_counts.get(
                "lab_or_synthetic",
                0,
            ) > 0
        ),

        "automatic_response_allowed": False,

        "limitations": list(LIMITATIONS),
    }

    # Do not classify missing evidence as zero risk.

    if not events:

        response.update({
            "assessment_status": "insufficient_evidence",

            "recommended_risk_score": None,
            "recommended_risk_level": None,

            "uncapped_score": None,
            "score_delta": None,

            "primary_event_id": None,
            "primary_event_severity": None,
            "primary_event_source": None,
            "primary_assessment_scope": None,

            "related_event_count": 0,
            "components": [],
        })

        return response

    # Group compatible linked evidence.

    group_keys = {
        event.id: related_group_key(
            event,
            base_scores[event.id].assessment_scope,
        )
        for event in events
    }

    group_counts = Counter(
        key
        for key in group_keys.values()
        if key is not None
    )

    candidates = []

    for event in events:

        group_key = group_keys[event.id]

        related_count = (
            group_counts[group_key] - 1
            if group_key is not None
            else 0
        )

        risk = calculate_risk_score(
            severity=event.severity,
            source=event.source,
            event_type=event.event_type,
            context=RiskContext(
                related_event_count=related_count,
                matched_indicator_confidence=None,
            ),
        )

        candidates.append(
            (
                event,
                risk,
                related_count,
            )
        )

    # Choose the strongest individual assessment.
    # Resolve ties deterministically.

    primary_event, primary_risk, related_count = min(
        candidates,
        key=lambda candidate: (
            -candidate[1].risk_score,
            -SEVERITY_WEIGHTS[candidate[0].severity],
            candidate[0].id,
        ),
    )

    response.update({
        "assessment_status": "ready",

        "recommended_risk_score": (
            primary_risk.risk_score
        ),

        "recommended_risk_level": (
            primary_risk.risk_level
        ),

        "uncapped_score": (
            primary_risk.uncapped_score
        ),

        "score_delta": (
            primary_risk.risk_score
            - current_score
        ),

        "primary_event_id": primary_event.id,

        "primary_event_severity": (
            primary_event.severity
        ),

        "primary_event_source": (
            primary_event.source
        ),

        "primary_assessment_scope": (
            primary_risk.assessment_scope
        ),

        "related_event_count": related_count,

        "components": [
            asdict(component)
            for component in primary_risk.components
        ],
    })

    return response