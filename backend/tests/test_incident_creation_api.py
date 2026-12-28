from datetime import datetime, timezone

import pytest

from fastapi.testclient import TestClient

from sqlalchemy import (
    create_engine,
    event,
    func,
    select,
)

from sqlalchemy.exc import SQLAlchemyError

from sqlalchemy.orm import Session

from sqlalchemy.pool import StaticPool

import app.main as main_module

import app.api.incident_creation as creation_api

from app.database.base import Base

from app.database.session import get_db

from app.models import (
    asset,
    foundation,
    traffic_flow,
    traffic_capture_import,
    suricata_import,
    behavioral_anomaly,
    correlation,
    incident_correlation,
)

from app.models.security_event import SecurityEvent

from app.models.incident import Incident

from app.models.foundation import (
    AuditLog,
    ResponseAction,
    FirewallPolicy,
)

from app.models.incident_correlation import (
    IncidentCorrelationLink,
)


def make_event(event_type, severity, second):

    return SecurityEvent(
        title=f"LAB {event_type}",
        description="Synthetic integration test.",
        event_type=event_type,
        severity=severity,
        source_ip="192.168.50.20",
        destination_ip="192.168.50.10",
        protocol="TCP",
        source="manual_test",
        status="new",
        detected_at=datetime(
            2026, 12, 12, 5, 23,
            second,
            tzinfo=timezone.utc,
        ),
    )


@pytest.fixture
def environment(monkeypatch):

    engine = create_engine(
        "sqlite://",
        connect_args={
            "check_same_thread": False,
        },
        poolclass=StaticPool,
    )

    @event.listens_for(engine, "connect")
    def enable_foreign_keys(connection, _record):

        connection.execute(
            "PRAGMA foreign_keys=ON"
        )

    Base.metadata.create_all(bind=engine)

    with Session(engine) as db:

        db.add_all([
            make_event(
                "port_scan",
                "high",
                10,
            ),
            make_event(
                "authentication_failure",
                "medium",
                20,
            ),
        ])

        db.commit()

    def override_get_db():

        with Session(engine) as db:

            yield db

    monkeypatch.setattr(
        main_module,
        "init_db",
        lambda: None,
    )

    monkeypatch.setattr(
        main_module,
        "engine",
        engine,
    )

    monkeypatch.setitem(
        main_module.app.dependency_overrides,
        get_db,
        override_get_db,
    )

    try:

        with TestClient(main_module.app) as client:

            yield client, engine

    finally:

        engine.dispose()


def save_correlation(client):

    response = client.post(
        "/api/correlation/analyze",
        json={
            "start_at": "2026-12-12T05:20:00Z",
            "end_at": "2026-12-12T05:30:00Z",
            "source": "manual_test",
            "window_seconds": 300,
            "min_events": 2,
            "persist": True,
        },
    )

    assert response.status_code == 200, response.text

    result = response.json()

    return result["persistence"][
        "imported_snapshot_ids"
    ][0]


def promote(client, snapshot_id):

    return client.post(
        f"/api/incidents/from-recommendation/{snapshot_id}",
        json={
            "confirm": True,
        },
    )


def count_rows(engine, model):

    with Session(engine) as db:

        return db.scalar(
            select(func.count())
            .select_from(model)
        )


def count_audit(engine, action):

    with Session(engine) as db:

        return db.scalar(
            select(func.count())
            .select_from(AuditLog)
            .where(AuditLog.action == action)
        )


def add_related_event(engine):

    with Session(engine) as db:

        db.add(
            make_event(
                "suspicious_connection",
                "medium",
                30,
            )
        )

        db.commit()


def test_create_incident_and_audit(environment):

    client, engine = environment

    snapshot_id = save_correlation(client)

    response = promote(client, snapshot_id)

    assert response.status_code == 201, response.text

    result = response.json()

    assert result["created"] is True

    incident = result["incident"]

    assert incident["title"].startswith("[LAB]")
    assert incident["severity"] == "high"
    assert incident["risk_score"] == 68
    assert incident["status"] == "open"
    assert incident["event_ids"] == [1, 2]

    assert result["provenance"]["is_test_data"] is True

    assert result["automatic_response_allowed"] is False

    assert count_rows(engine, Incident) == 1

    assert count_rows(
        engine,
        IncidentCorrelationLink,
    ) == 1

    assert count_audit(
        engine,
        "incident.created",
    ) == 1

    assert count_audit(
        engine,
        "incident.created_from_recommendation",
    ) == 1

    assert count_rows(engine, FirewallPolicy) == 0
    assert count_rows(engine, ResponseAction) == 0

    with Session(engine) as db:

        audit = db.scalar(
            select(AuditLog)
            .where(
                AuditLog.action
                == "incident.created_from_recommendation"
            )
        )

        assert audit.resource_id == incident["id"]

        assert (
            audit.details["correlation_snapshot_id"]
            == snapshot_id
        )

        assert audit.details[
            "explicit_confirmation"
        ] is True


def test_duplicate_request(environment):

    client, engine = environment

    snapshot_id = save_correlation(client)

    first = promote(client, snapshot_id)

    second = promote(client, snapshot_id)

    assert first.status_code == 201
    assert second.status_code == 200

    assert second.json()["created"] is False

    assert (
        first.json()["incident"]["id"]
        == second.json()["incident"]["id"]
    )

    assert count_rows(engine, Incident) == 1

    assert count_audit(
        engine,
        "incident.created_from_recommendation",
    ) == 1


def test_requires_explicit_confirmation(environment):

    client, engine = environment

    snapshot_id = save_correlation(client)

    url = f"/api/incidents/from-recommendation/{snapshot_id}"

    for payload in [
        {},
        {"confirm": False},
        {"confirm": "true"},
        {"confirm": True, "risk_score": 100},
    ]:

        response = client.post(
            url,
            json=payload,
        )

        assert response.status_code == 422

    assert count_rows(engine, Incident) == 0


def test_missing_and_invalid_snapshot(environment):

    client, engine = environment

    response = promote(
        client,
        "d" * 64,
    )

    assert response.status_code == 404

    response = promote(
        client,
        "invalid-snapshot",
    )

    assert response.status_code == 422

    assert count_rows(engine, Incident) == 0


def test_get_incident_provenance(environment):

    client, _engine = environment

    snapshot_id = save_correlation(client)

    result = promote(
        client,
        snapshot_id,
    ).json()

    incident_id = result["incident"]["id"]

    response = client.get(
        f"/api/incidents/{incident_id}/provenance"
    )

    assert response.status_code == 200

    provenance = response.json()

    assert provenance["origin"] == "correlation_recommendation"

    assert (
        provenance["provenance"]["correlation_snapshot_id"]
        == snapshot_id
    )

    missing = client.get(
        "/api/incidents/99999/provenance"
    )

    assert missing.status_code == 404


def test_manual_incident_provenance(environment):

    client, _engine = environment

    response = client.post(
        "/api/incidents",
        json={
            "title": "Manual laboratory investigation",
            "severity": "low",
            "risk_score": 20,
        },
    )

    assert response.status_code == 201

    incident_id = response.json()["id"]

    response = client.get(
        f"/api/incidents/{incident_id}/provenance"
    )

    assert response.status_code == 200

    assert response.json()["origin"] == "manual"
    assert response.json()["provenance"] is None


def test_recommendation_history_after_creation(environment):

    client, _engine = environment

    snapshot_id = save_correlation(client)

    before = client.get(
        "/api/correlation/summary"
    ).json()

    assert before["latest_pending_reviews"] == 1

    response = promote(client, snapshot_id)

    assert response.status_code == 201

    incident_id = response.json()["incident"]["id"]

    response = client.get(
        f"/api/correlation/groups/{snapshot_id}"
    )

    assert response.status_code == 200

    recommendation = response.json()["recommendation"]

    assert recommendation["review_status"] == "incident_linked"

    assert recommendation["linked_incident_id"] == incident_id

    assert recommendation["linked_snapshot_id"] == snapshot_id

    response = client.get(
        "/api/correlation/recommendations"
    )

    assert response.status_code == 200

    assert response.json()["items"][0][
        "linked_incident_id"
    ] == incident_id

    after = client.get(
        "/api/correlation/summary"
    ).json()

    assert after["latest_pending_reviews"] == 0
    assert after["latest_recommendations"] == 1


def test_reject_stale_snapshot(environment):

    client, engine = environment

    original = save_correlation(client)

    add_related_event(engine)

    latest = save_correlation(client)

    assert original != latest

    response = promote(client, original)

    assert response.status_code == 409

    assert response.json()["detail"]["code"] == "stale_snapshot"

    assert count_rows(engine, Incident) == 0

    response = promote(client, latest)

    assert response.status_code == 201

    assert response.json()["incident"]["event_ids"] == [1, 2, 3]


def test_future_snapshot_preserves_incident(environment):

    client, engine = environment

    original = save_correlation(client)

    first = promote(client, original)

    assert first.status_code == 201

    incident_id = first.json()["incident"]["id"]

    add_related_event(engine)

    latest = save_correlation(client)

    assert original != latest

    response = client.get(
        f"/api/correlation/groups/{latest}"
    )

    assert response.status_code == 200

    recommendation = response.json()["recommendation"]

    assert recommendation["review_status"] == "incident_linked"
    assert recommendation["linked_incident_id"] == incident_id

    summary = client.get(
        "/api/correlation/summary"
    ).json()

    assert summary["latest_pending_reviews"] == 0

    second = promote(client, latest)

    assert second.status_code == 200

    result = second.json()

    assert result["created"] is False
    assert result["incident"]["id"] == incident_id
    assert result["incident"]["event_ids"] == [1, 2]

    assert result["provenance"][
        "correlation_snapshot_id"
    ] == original

    assert count_rows(engine, Incident) == 1


def test_rollback_when_audit_fails(
    environment,
    monkeypatch,
):

    client, engine = environment

    snapshot_id = save_correlation(client)

    def failing_audit(*args, **kwargs):

        raise SQLAlchemyError(
            "Synthetic audit failure."
        )

    monkeypatch.setattr(
        creation_api,
        "add_audit",
        failing_audit,
    )

    response = promote(client, snapshot_id)

    assert response.status_code == 500

    assert count_rows(engine, Incident) == 0

    assert count_rows(
        engine,
        IncidentCorrelationLink,
    ) == 0

    assert count_audit(
        engine,
        "incident.created",
    ) == 0

    assert count_audit(
        engine,
        "incident.created_from_recommendation",
    ) == 0
