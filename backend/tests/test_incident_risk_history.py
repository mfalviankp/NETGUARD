
import pytest

from fastapi import FastAPI
from fastapi.testclient import TestClient

from sqlalchemy import (
    create_engine,
    event,
    func,
    select,
)

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api.incidents import router

from app.database.base import Base
from app.database.session import get_db

from app.models.incident import Incident
from app.models.security_event import SecurityEvent
from app.models.foundation import AuditLog

from app.models.incident_risk_assessment import (
    IncidentRiskAssessmentSnapshot,
)


@pytest.fixture
def history_client():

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
    )

    engine = create_engine(
        "sqlite://",

        connect_args={
            "check_same_thread": False,
        },

        poolclass=StaticPool,
    )

    @event.listens_for(engine, "connect")
    def enable_foreign_keys(
        connection,
        _record,
    ):

        connection.execute(
            "PRAGMA foreign_keys=ON"
        )

    Base.metadata.create_all(
        bind=engine
    )

    TestSession = sessionmaker(
        bind=engine,
        autoflush=False,
    )

    with TestSession() as db:

        events = [
            SecurityEvent(
                id=1,
                title="LAB Port Scan",
                event_type="port_scan",
                severity="high",
                source="manual_test",
                source_ip="192.168.50.20",
                status="new",
            ),

            SecurityEvent(
                id=2,
                title="LAB Authentication Failure",
                event_type="authentication_failure",
                severity="medium",
                source="manual_test",
                source_ip="192.168.50.20",
                status="new",
            ),
        ]

        first = Incident(
            id=1,
            title="LAB Risk Incident",
            severity="medium",
            status="resolved",
            risk_score=0,
            events=events,
        )

        empty = Incident(
            id=2,
            title="Empty Incident",
            severity="info",
            status="open",
            risk_score=0,
        )

        db.add_all([
            first,
            empty,
        ])

        db.commit()

    app = FastAPI()

    app.include_router(router)

    def override_db():

        with TestSession() as db:

            yield db

    app.dependency_overrides[get_db] = (
        override_db
    )

    try:

        with TestClient(app) as client:

            yield client, TestSession

    finally:

        app.dependency_overrides.clear()

        engine.dispose()


# ==========================================
# Testing helpers
# ==========================================

def save_snapshot(client):

    return client.post(
        "/api/incidents/1/risk-assessment",

        json={
            "confirm": True,
        },
    )


def snapshot_count(db):

    return db.scalar(
        select(func.count())
        .select_from(
            IncidentRiskAssessmentSnapshot
        )
    )


def audit_count(db):

    return db.scalar(
        select(func.count())
        .select_from(AuditLog)
        .where(
            AuditLog.action
            == "incident.risk_assessment.saved"
        )
    )


# ==========================================
# Risk Assessment History Tests
# ==========================================

def test_save_assessment_and_audit(
    history_client,
):

    client, TestSession = history_client

    response = save_snapshot(client)

    assert response.status_code == 201

    data = response.json()

    assert data["created"] is True

    assert (
        data["snapshot"]["assessment"]
        ["recommended_risk_score"]
        == 68
    )

    assert len(
        data["snapshot"]["fingerprint"]
    ) == 64

    assert len(
        data["snapshot"]["evidence"]
    ) == 2

    assert (
        data["automatic_response_allowed"]
        is False
    )

    with TestSession() as db:

        assert snapshot_count(db) == 1

        assert audit_count(db) == 1

        incident = db.get(
            Incident,
            1,
        )

        assert incident.risk_score == 0

        assert incident.status == "resolved"


def test_duplicate_assessment(
    history_client,
):

    client, TestSession = history_client

    first = save_snapshot(client)

    second = save_snapshot(client)

    assert first.status_code == 201

    assert second.status_code == 200

    assert second.json()["created"] is False

    assert (
        first.json()["snapshot"]["id"]
        == second.json()["snapshot"]["id"]
    )

    with TestSession() as db:

        assert snapshot_count(db) == 1

        assert audit_count(db) == 1


def test_preview_does_not_save(
    history_client,
):

    client, TestSession = history_client

    response = client.get(
        "/api/incidents/1/risk-assessment"
    )

    assert response.status_code == 200

    with TestSession() as db:

        assert snapshot_count(db) == 0

        assert audit_count(db) == 0


def test_changed_evidence_creates_snapshot(
    history_client,
):

    client, TestSession = history_client

    first = save_snapshot(client)

    assert first.status_code == 201

    with TestSession() as db:

        event = db.get(
            SecurityEvent,
            1,
        )

        event.severity = "critical"

        db.commit()

    second = save_snapshot(client)

    assert second.status_code == 201

    assert (
        second.json()["snapshot"]["assessment"]
        ["recommended_risk_score"]
        == 88
    )

    assert (
        first.json()["snapshot"]["fingerprint"]
        != second.json()["snapshot"]["fingerprint"]
    )

    history = client.get(
        "/api/incidents/1/risk-assessment/history"
    ).json()

    assert history["total"] == 2

    assert (
        history["items"][0]["assessment"]
        ["recommended_risk_score"]
        == 88
    )

    assert (
        history["items"][1]["assessment"]
        ["recommended_risk_score"]
        == 68
    )

    page = client.get(
        "/api/incidents/1/risk-assessment/history",

        params={
            "offset": 1,
            "limit": 1,
        },
    ).json()

    assert page["total"] == 2

    assert len(page["items"]) == 1

    assert (
        page["items"][0]["id"]
        == first.json()["snapshot"]["id"]
    )


def test_insufficient_evidence(
    history_client,
):

    client, TestSession = history_client

    response = client.post(
        "/api/incidents/2/risk-assessment",

        json={
            "confirm": True,
        },
    )

    assert response.status_code == 409

    with TestSession() as db:

        assert snapshot_count(db) == 0


def test_missing_incident(
    history_client,
):

    client, _ = history_client

    save = client.post(
        "/api/incidents/999/risk-assessment",

        json={
            "confirm": True,
        },
    )

    history = client.get(
        "/api/incidents/999/risk-assessment/history"
    )

    assert save.status_code == 404

    assert history.status_code == 404


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"confirm": False},
    ],
)
def test_explicit_confirmation_required(
    history_client,
    payload,
):

    client, TestSession = history_client

    response = client.post(
        "/api/incidents/1/risk-assessment",
        json=payload,
    )

    assert response.status_code == 422

    with TestSession() as db:

        assert snapshot_count(db) == 0


@pytest.mark.parametrize(
    "params",
    [
        {"offset": -1},
        {"limit": 0},
        {"limit": 201},
    ],
)
def test_invalid_history_pagination(
    history_client,
    params,
):

    client, _ = history_client

    response = client.get(
        "/api/incidents/1/risk-assessment/history",
        params=params,
    )

    assert response.status_code == 422


def test_transaction_rollback(
    history_client,
    monkeypatch,
):

    client, TestSession = history_client

    def failed_audit(*args, **kwargs):

        raise SQLAlchemyError(
            "Simulated audit failure"
        )

    monkeypatch.setattr(
        "app.incidents.risk_assessment_history.add_audit",
        failed_audit,
    )

    response = save_snapshot(client)

    assert response.status_code == 500

    with TestSession() as db:

        assert snapshot_count(db) == 0

        assert audit_count(db) == 0

