from datetime import datetime, timezone

import pytest

from fastapi import FastAPI
from fastapi.testclient import TestClient

from sqlalchemy import (
    create_engine,
    select,
    func,
)

from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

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


def timestamp(minute):

    return datetime(
        2025,
        10,
        10,
        8,
        minute,
        tzinfo=timezone.utc,
    )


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

        event_record = SecurityEvent(
            id=1,
            title="Laboratory security event",
            event_type="port_scan",
            severity="high",
            source="manual_test",
            source_ip="192.168.50.20",
            detected_at=timestamp(0),
            created_at=timestamp(0),
        )

        db.add(event_record)

        db.flush()

        first_incident = Incident(
            id=1,
            title="Laboratory investigation",
            severity="high",
            status="open",
            risk_score=68,
            created_at=timestamp(1),
            updated_at=timestamp(1),
            events=[event_record],
        )

        second_incident = Incident(
            id=2,
            title="Separate incident",
            severity="medium",
            status="open",
            risk_score=40,
            created_at=timestamp(1),
            updated_at=timestamp(1),
        )

        db.add_all([
            first_incident,
            second_incident,
        ])

        db.flush()

        db.add_all([

            IncidentInvestigationNote(
                id=1,
                incident_id=1,
                category="observation",
                content="Initial laboratory observation.",
                actor="local",
                related_event_id=1,
                created_at=timestamp(2),
            ),

            IncidentInvestigationNote(
                id=2,
                incident_id=1,
                category="analysis",
                content="Laboratory evidence reviewed.",
                actor="local",
                created_at=timestamp(2),
            ),

            IncidentInvestigationNote(
                id=3,
                incident_id=2,
                category="decision",
                content="Separate incident decision.",
                actor="local",
                created_at=timestamp(3),
            ),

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


TIMELINE_URL = "/api/incidents/1/timeline"


def test_timeline_contains_notes(environment):

    client, _ = environment

    response = client.get(
        TIMELINE_URL,
    )

    assert response.status_code == 200

    result = response.json()

    assert result["total"] == 4

    assert [
        item["entry_id"]
        for item in result["items"]
    ] == [
        "security_event:1",
        "incident_created:1",
        "investigation_note:1",
        "investigation_note:2",
    ]


def test_note_filter(environment):

    client, _ = environment

    response = client.get(
        TIMELINE_URL,
        params={
            "kind": "investigation_note",
        },
    )

    assert response.status_code == 200

    result = response.json()

    assert result["total"] == 2

    assert all(
        item["kind"] == "investigation_note"
        for item in result["items"]
    )

    note = result["items"][0]

    assert note["description"] == (
        "Initial laboratory observation."
    )

    assert note["details"]["actor"] == "local"

    assert note["details"]["category"] == "observation"

    assert note["details"]["related_event_id"] == 1

    assert note["occurred_at"] == note["recorded_at"]

    assert note["occurred_at"].endswith("+00:00")


def test_note_pagination(environment):

    client, _ = environment

    response = client.get(
        TIMELINE_URL,
        params={
            "kind": "investigation_note",
            "order": "desc",
            "offset": 1,
            "limit": 1,
        },
    )

    assert response.status_code == 200

    result = response.json()

    assert result["total"] == 2

    assert len(result["items"]) == 1

    assert result["items"][0]["entry_id"] == (
        "investigation_note:1"
    )


def test_note_isolation(environment):

    client, _ = environment

    response = client.get(
        "/api/incidents/2/timeline",
        params={
            "kind": "investigation_note",
        },
    )

    assert response.status_code == 200

    result = response.json()

    assert result["total"] == 1

    assert result["items"][0]["entry_id"] == (
        "investigation_note:3"
    )

    assert result["items"][0]["details"][
        "incident_id"
    ] == 2


def test_create_note_appears_in_timeline(
    environment,
):

    client, _ = environment

    response = client.post(
        "/api/incidents/1/notes",
        json={
            "category": "follow_up",
            "content": "Review laboratory findings.",
            "related_event_id": 1,
        },
    )

    assert response.status_code == 201

    note_id = response.json()["id"]

    response = client.get(
        TIMELINE_URL,
        params={
            "kind": "investigation_note",
        },
    )

    assert response.status_code == 200

    result = response.json()

    assert result["total"] == 3

    entry = next(

        item for item in result["items"]

        if item["entry_id"] == (
            f"investigation_note:{note_id}"
        )
    )

    assert entry["details"]["category"] == (
        "follow_up"
    )

    assert entry["description"] == (
        "Review laboratory findings."
    )


def test_timeline_does_not_modify_records(
    environment,
):

    client, TestSession = environment

    with TestSession() as db:

        before = db.scalar(
            select(func.count())
            .select_from(AuditLog)
        )

    for _ in range(2):

        response = client.get(
            TIMELINE_URL,
        )

        assert response.status_code == 200

    with TestSession() as db:

        after = db.scalar(
            select(func.count())
            .select_from(AuditLog)
        )

        saved_incident = db.get(
            Incident,
            1,
        )

        count = db.scalar(
            select(func.count())
            .select_from(
                IncidentInvestigationNote
            )
        )

        assert before == after

        assert count == 3

        assert saved_incident.status == "open"

        assert saved_incident.risk_score == 68


def test_missing_incident_notes_timeline(
    environment,
):

    client, _ = environment

    response = client.get(
        "/api/incidents/999/timeline",
        params={
            "kind": "investigation_note",
        },
    )

    assert response.status_code == 404