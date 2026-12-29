import pytest

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api.incidents import router
from app.database.session import get_db
from app.models.incident import Incident
from app.models.security_event import SecurityEvent


def make_event(
    event_id,
    severity="high",
    source="manual_test",
    event_type="port_scan",
):

    return SecurityEvent(
        id=event_id,
        title=f"Security event {event_id}",
        severity=severity,
        event_type=event_type,
        source=source,
        source_ip="192.168.50.20",
        status="new",
        risk_score=None,
    )


def make_incident(
    incident_id=1,
    events=None,
    risk_score=0,
):

    return Incident(
        id=incident_id,
        title="LAB Risk Assessment",
        severity="medium",
        status="resolved",
        risk_score=risk_score,
        events=events or [],
    )


class ReadOnlyTestDatabase:

    def __init__(self):

        self.incidents = {}

    def get(
        self,
        model,
        identifier,
    ):

        assert model is Incident

        return self.incidents.get(
            identifier
        )

    def add(self, *args, **kwargs):

        raise AssertionError(
            "Risk assessment must not insert records"
        )

    def commit(self):

        raise AssertionError(
            "Risk assessment must not commit"
        )

    def flush(self):

        raise AssertionError(
            "Risk assessment must not flush"
        )

    def delete(self, *args, **kwargs):

        raise AssertionError(
            "Risk assessment must not delete records"
        )


@pytest.fixture
def risk_client():

    app = FastAPI()

    app.include_router(router)

    database = ReadOnlyTestDatabase()

    app.dependency_overrides[get_db] = (
        lambda: database
    )

    with TestClient(app) as client:

        yield client, database

    app.dependency_overrides.clear()


def test_risk_assessment_preview(
    risk_client,
):

    client, database = risk_client

    database.incidents[1] = make_incident(
        events=[
            make_event(
                1,
                severity="high",
            ),
            make_event(
                2,
                severity="medium",
            ),
        ]
    )

    response = client.get(
        "/api/incidents/1/risk-assessment"
    )

    assert response.status_code == 200

    data = response.json()

    assert data["incident_id"] == 1

    assert data["mode"] == "preview"

    assert data["assessment_status"] == "ready"

    assert data["evidence_count"] == 2

    assert data["recommended_risk_score"] == 68

    assert data["recommended_risk_level"] == "high"

    assert data["current_risk_score"] == 0

    assert data["is_test_data"] is True

    assert (
        data["automatic_response_allowed"]
        is False
    )


def test_risk_assessment_no_evidence(
    risk_client,
):

    client, database = risk_client

    database.incidents[1] = make_incident()

    response = client.get(
        "/api/incidents/1/risk-assessment"
    )

    assert response.status_code == 200

    data = response.json()

    assert (
        data["assessment_status"]
        == "insufficient_evidence"
    )

    assert data["evidence_count"] == 0

    assert data["recommended_risk_score"] is None

    assert data["recommended_risk_level"] is None

    assert data["components"] == []


def test_risk_assessment_missing_incident(
    risk_client,
):

    client, _database = risk_client

    response = client.get(
        "/api/incidents/999/risk-assessment"
    )

    assert response.status_code == 404

    assert (
        response.json()["detail"]
        == "Incident not found"
    )


@pytest.mark.parametrize(
    "incident_id",
    [
        "0",
        "-1",
        "invalid",
    ],
)
def test_invalid_incident_identifier(
    risk_client,
    incident_id,
):

    client, _database = risk_client

    response = client.get(
        f"/api/incidents/{incident_id}/risk-assessment"
    )

    assert response.status_code == 422


def test_risk_assessment_mixed_provenance(
    risk_client,
):

    client, database = risk_client

    database.incidents[1] = make_incident(
        events=[
            make_event(
                1,
                source="manual_test",
            ),
            make_event(
                2,
                source="suricata_eve_offline",
            ),
        ]
    )

    response = client.get(
        "/api/incidents/1/risk-assessment"
    )

    assert response.status_code == 200

    data = response.json()

    assert (
        data["assessment_scope"]
        == "mixed_provenance"
    )

    assert data["is_test_data"] is None

    assert data["contains_test_data"] is True

    assert data["related_event_count"] == 0

    assert data["recommended_risk_score"] == 65


def test_invalid_stored_risk_score(
    risk_client,
):

    client, database = risk_client

    database.incidents[1] = make_incident(
        risk_score=101,
    )

    response = client.get(
        "/api/incidents/1/risk-assessment"
    )

    assert response.status_code == 409


def test_repeated_assessment_is_read_only(
    risk_client,
):

    client, database = risk_client

    event = make_event(1)

    incident = make_incident(
        events=[event],
        risk_score=20,
    )

    database.incidents[1] = incident

    first = client.get(
        "/api/incidents/1/risk-assessment"
    )

    second = client.get(
        "/api/incidents/1/risk-assessment"
    )

    assert first.status_code == 200

    assert second.status_code == 200

    assert first.json() == second.json()

    assert incident.risk_score == 20

    assert incident.status == "resolved"

    assert incident.severity == "medium"

    assert event.risk_score is None


def test_offline_suricata_assessment(
    risk_client,
):

    client, database = risk_client

    database.incidents[1] = make_incident(
        events=[
            make_event(
                1,
                source="suricata_eve_offline",
            )
        ]
    )

    response = client.get(
        "/api/incidents/1/risk-assessment"
    )

    assert response.status_code == 200

    data = response.json()

    assert (
        data["assessment_scope"]
        == "offline_alert_review"
    )

    assert data["is_test_data"] is False

    assert data["contains_test_data"] is False

    assert (
        data["automatic_response_allowed"]
        is False
    )