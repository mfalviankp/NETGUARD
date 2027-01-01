import pytest

from fastapi import FastAPI
from fastapi.testclient import TestClient

from sqlalchemy import create_engine, select, func
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from sqlalchemy.exc import SQLAlchemyError

from app.database.base import Base
from app.database.session import get_db
from app.api.incidents import router

from app.models import (
    asset,
    security_event,
    traffic_flow,
    incident,
    foundation,
    traffic_capture_import,
    suricata_import,
    behavioral_anomaly,
    correlation,
    incident_correlation,
    incident_lifecycle,
    incident_risk_assessment,
    incident_investigation_note,
)

from app.models.incident import Incident

from app.models.security_event import SecurityEvent

from app.models.foundation import AuditLog

from app.models.incident_investigation_note import (
    IncidentInvestigationNote,
)

from app.incidents import investigation_notes


@pytest.fixture
def environment():

    engine = create_engine(
        "sqlite://",
        connect_args={
            "check_same_thread": False,
        },
        poolclass=StaticPool,
    )

    Base.metadata.create_all(
        bind=engine
    )

    TestSession = sessionmaker(
        bind=engine,
        autoflush=False,
        autocommit=False,
    )

    with TestSession() as db:

        first_event = SecurityEvent(
            title="Lab security event",
            event_type="port_scan",
            severity="high",
            source="manual_test",
            source_ip="192.168.50.20",
        )

        second_event = SecurityEvent(
            title="Unlinked lab event",
            event_type="authentication_failure",
            severity="medium",
            source="manual_test",
            source_ip="192.168.50.30",
        )

        db.add_all([
            first_event,
            second_event,
        ])

        db.flush()

        first_incident = Incident(
            title="Laboratory investigation",
            severity="high",
            risk_score=68,
            status="open",
            events=[first_event],
        )

        second_incident = Incident(
            title="Separate laboratory incident",
            severity="medium",
            risk_score=40,
            status="open",
            events=[second_event],
        )

        db.add_all([
            first_incident,
            second_incident,
        ])

        db.commit()

    app = FastAPI()

    app.include_router(router)

    def override_get_db():

        with TestSession() as db:

            yield db

    app.dependency_overrides[
        get_db
    ] = override_get_db

    try:

        with TestClient(app) as client:

            yield client, TestSession

    finally:

        app.dependency_overrides.clear()

        engine.dispose()


NOTES_URL = "/api/incidents/1/notes"


def test_create_note(environment):

    client, TestSession = environment

    response = client.post(
        NOTES_URL,
        json={
            "category": "observation",
            "content": "  Authorized lab review.  ",
            "related_event_id": 1,
        },
    )

    assert response.status_code == 201

    result = response.json()

    assert result["incident_id"] == 1
    assert result["category"] == "observation"
    assert result["content"] == "Authorized lab review."
    assert result["actor"] == "local"
    assert result["related_event_id"] == 1
    assert result["created_at"].endswith("+00:00")

    with TestSession() as db:

        stored = db.get(
            IncidentInvestigationNote,
            result["id"],
        )

        assert stored is not None

        audit = db.scalar(
            select(AuditLog).where(
                AuditLog.action
                == "incident.investigation_note.created",
                AuditLog.resource_id
                == stored.id,
            )
        )

        assert audit is not None
        assert "content" not in audit.details

        saved_incident = db.get(
            Incident,
            1,
        )

        assert saved_incident.status == "open"
        assert saved_incident.risk_score == 68


def test_create_without_related_event(environment):

    client, _ = environment

    response = client.post(
        NOTES_URL,
        json={
            "category": "analysis",
            "content": "Laboratory evidence reviewed.",
        },
    )

    assert response.status_code == 201
    assert response.json()["related_event_id"] is None


def test_list_empty_notes(environment):

    client, _ = environment

    response = client.get(
        NOTES_URL
    )

    assert response.status_code == 200

    result = response.json()

    assert result["incident_id"] == 1
    assert result["total"] == 0
    assert result["items"] == []


def test_list_filter_and_pagination(environment):

    client, _ = environment

    for category in [
        "observation",
        "analysis",
        "decision",
    ]:

        response = client.post(
            NOTES_URL,
            json={
                "category": category,
                "content": f"Lab note: {category}",
            },
        )

        assert response.status_code == 201

    result = client.get(
        NOTES_URL
    ).json()

    assert result["total"] == 3

    assert result["items"][0]["category"] == "decision"

    filtered = client.get(
        NOTES_URL,
        params={
            "category": "analysis",
        },
    ).json()

    assert filtered["total"] == 1

    assert filtered["items"][0]["category"] == "analysis"

    page = client.get(
        NOTES_URL,
        params={
            "offset": 1,
            "limit": 1,
        },
    ).json()

    assert page["total"] == 3
    assert len(page["items"]) == 1
    assert page["items"][0]["category"] == "analysis"


def test_incident_isolation(environment):

    client, _ = environment

    response = client.post(
        NOTES_URL,
        json={
            "category": "observation",
            "content": "Incident one only.",
        },
    )

    assert response.status_code == 201

    response = client.get(
        "/api/incidents/2/notes"
    )

    assert response.status_code == 200
    assert response.json()["total"] == 0


def test_missing_incident(environment):

    client, _ = environment

    url = "/api/incidents/999/notes"

    response = client.get(url)

    assert response.status_code == 404

    response = client.post(
        url,
        json={
            "category": "analysis",
            "content": "Test note.",
        },
    )

    assert response.status_code == 404


@pytest.mark.parametrize(
    "payload",
    [
        {
            "category": "invalid",
            "content": "Test",
        },
        {
            "category": "analysis",
            "content": "",
        },
        {
            "category": "analysis",
            "content": "   ",
        },
        {
            "category": "analysis",
            "content": "x" * 4001,
        },
        {
            "category": "analysis",
            "content": "Test",
            "related_event_id": 0,
        },
        {
            "category": "analysis",
            "content": "Test",
            "actor": "administrator",
        },
    ],
)
def test_invalid_payload(
    environment,
    payload,
):

    client, _ = environment

    response = client.post(
        NOTES_URL,
        json=payload,
    )

    assert response.status_code == 422


def test_unlinked_event(environment):

    client, _ = environment

    response = client.post(
        NOTES_URL,
        json={
            "category": "evidence",
            "content": "Invalid event reference.",
            "related_event_id": 2,
        },
    )

    assert response.status_code == 422


@pytest.mark.parametrize(
    "params",
    [
        {"offset": -1},
        {"limit": 0},
        {"limit": 201},
        {"category": "invalid"},
    ],
)
def test_invalid_query(
    environment,
    params,
):

    client, _ = environment

    response = client.get(
        NOTES_URL,
        params=params,
    )

    assert response.status_code == 422


def test_transaction_rollback(
    environment,
    monkeypatch,
):

    client, TestSession = environment

    def fail_audit(*args, **kwargs):

        raise SQLAlchemyError(
            "Simulated audit failure"
        )

    monkeypatch.setattr(
        investigation_notes,
        "add_audit",
        fail_audit,
    )

    response = client.post(
        NOTES_URL,
        json={
            "category": "decision",
            "content": "Rollback validation.",
        },
    )

    assert response.status_code == 500

    with TestSession() as db:

        count = db.scalar(
            select(func.count())
            .select_from(
                IncidentInvestigationNote
            )
        )

        assert count == 0