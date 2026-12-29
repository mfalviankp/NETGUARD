import pytest

from app.incidents.risk_assessment import (
    assess_incident_risk,
)

from app.models.incident import Incident
from app.models.security_event import SecurityEvent


def make_event(
    event_id,
    severity="high",
    source="manual_test",
    event_type="port_scan",
    source_ip="192.168.50.20",
):

    return SecurityEvent(
        id=event_id,
        title=f"Test event {event_id}",
        severity=severity,
        source=source,
        event_type=event_type,
        source_ip=source_ip,
        status="new",
        risk_score=None,
    )


def make_incident(
    events=None,
    risk_score=40,
):

    return Incident(
        id=1,
        title="LAB Incident Risk Assessment",
        severity="medium",
        status="open",
        risk_score=risk_score,
        events=events or [],
    )


def test_no_linked_events():

    incident = make_incident()

    result = assess_incident_risk(
        incident
    )

    assert (
        result["assessment_status"]
        == "insufficient_evidence"
    )

    assert result["evidence_count"] == 0

    assert result["recommended_risk_score"] is None

    assert result["current_risk_score"] == 40


def test_single_event():

    incident = make_incident([
        make_event(1)
    ])

    result = assess_incident_risk(
        incident
    )

    assert result["recommended_risk_score"] == 65

    assert result["recommended_risk_level"] == "high"

    assert result["related_event_count"] == 0

    assert result["is_test_data"] is True


def test_related_events_scoring():

    incident = make_incident([
        make_event(1, severity="high"),
        make_event(2, severity="medium"),
    ])

    result = assess_incident_risk(
        incident
    )

    assert result["evidence_count"] == 2

    assert result["recommended_risk_score"] == 68

    assert result["primary_event_id"] == 1

    assert result["related_event_count"] == 1

    assert result["score_delta"] == 28


def test_different_source_ips():

    incident = make_incident([
        make_event(
            1,
            source_ip="192.168.50.20",
        ),
        make_event(
            2,
            source_ip="192.168.50.30",
        ),
    ])

    result = assess_incident_risk(
        incident
    )

    assert result["recommended_risk_score"] == 65

    assert result["related_event_count"] == 0


def test_mixed_provenance():

    incident = make_incident([
        make_event(
            1,
            source="manual_test",
        ),
        make_event(
            2,
            source="suricata_eve_offline",
        ),
    ])

    result = assess_incident_risk(
        incident
    )

    assert (
        result["assessment_scope"]
        == "mixed_provenance"
    )

    assert result["contains_test_data"] is True

    assert result["is_test_data"] is None

    assert result["recommended_risk_score"] == 65

    assert result["related_event_count"] == 0


def test_lab_validation_isolation():

    incident = make_incident([
        make_event(
            1,
            severity="low",
            source="suricata_eve_offline",
            event_type="lab_validation",
        ),
        make_event(
            2,
            severity="low",
            source="suricata_eve_offline",
            event_type="intrusion_alert",
        ),
    ])

    result = assess_incident_risk(
        incident
    )

    assert (
        result["assessment_scope"]
        == "mixed_provenance"
    )

    assert result["recommended_risk_score"] == 20

    assert result["related_event_count"] == 0


def test_unknown_source():

    incident = make_incident([
        make_event(
            1,
            source="unknown_source",
        ),
        make_event(
            2,
            source="unknown_source",
        ),
    ])

    result = assess_incident_risk(
        incident
    )

    assert (
        result["assessment_scope"]
        == "unverified_origin"
    )

    assert result["is_test_data"] is None

    assert result["related_event_count"] == 0

    assert result["automatic_response_allowed"] is False


def test_behavioral_dataset_not_combined():

    incident = make_incident([
        make_event(
            1,
            source="behavioral_anomaly_offline",
        ),
        make_event(
            2,
            source="behavioral_anomaly_offline",
        ),
    ])

    result = assess_incident_risk(
        incident
    )

    assert result["is_test_data"] is True

    assert result["recommended_risk_score"] == 65

    assert result["related_event_count"] == 0


def test_missing_source_ip():

    incident = make_incident([
        make_event(
            1,
            source_ip=None,
        ),
        make_event(
            2,
            source_ip=None,
        ),
    ])

    result = assess_incident_risk(
        incident
    )

    assert result["recommended_risk_score"] == 65

    assert result["related_event_count"] == 0


def test_maximum_risk_score():

    events = [
        make_event(
            event_id,
            severity="critical",
        )
        for event_id in range(1, 9)
    ]

    incident = make_incident(events)

    result = assess_incident_risk(
        incident
    )

    assert result["recommended_risk_score"] == 100

    assert (
        result["recommended_risk_level"]
        == "critical"
    )

    assert result["related_event_count"] == 7

    components = {
        component["name"]: component["points"]
        for component in result["components"]
    }

    assert components["event_severity"] == 85

    assert components["related_events"] == 15

    assert components["threat_intelligence"] == 0


def test_duplicate_events_not_counted():

    event = make_event(1)

    incident = make_incident([
        event,
        event,
    ])

    result = assess_incident_risk(
        incident
    )

    assert result["evidence_count"] == 1

    assert result["duplicate_events"] == 1

    assert result["recommended_risk_score"] == 65


def test_conflicting_duplicate_events():

    incident = make_incident([
        make_event(
            1,
            severity="high",
        ),
        make_event(
            1,
            severity="low",
        ),
    ])

    with pytest.raises(
        ValueError,
        match="Conflicting security event",
    ):

        assess_incident_risk(
            incident
        )


def test_deterministic_primary_event():

    first = make_event(
        1,
        source_ip="192.168.50.20",
    )

    second = make_event(
        2,
        source_ip="192.168.50.30",
    )

    result_a = assess_incident_risk(
        make_incident([
            first,
            second,
        ])
    )

    result_b = assess_incident_risk(
        make_incident([
            second,
            first,
        ])
    )

    assert result_a == result_b

    assert result_a["primary_event_id"] == 1


def test_read_only_assessment():

    event = make_event(1)

    event.risk_score = 99

    incident = make_incident(
        [event],
        risk_score=20,
    )

    result = assess_incident_risk(
        incident
    )

    assert result["recommended_risk_score"] == 65

    assert incident.risk_score == 20

    assert incident.severity == "medium"

    assert incident.status == "open"

    assert event.risk_score == 99

    assert result["mode"] == "preview"

    assert result["automatic_response_allowed"] is False


def test_invalid_incident_risk_score():

    incident = make_incident(
        risk_score=101,
    )

    with pytest.raises(ValueError):

        assess_incident_risk(
            incident
        )


def test_invalid_event_severity():

    incident = make_incident([
        make_event(
            1,
            severity="invalid",
        )
    ])

    with pytest.raises(ValueError):

        assess_incident_risk(
            incident
        )