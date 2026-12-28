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

import app.incidents.lifecycle as lifecycle_engine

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

from app.models.incident import Incident

from app.models.foundation import (
    AuditLog,
    FirewallPolicy,
    ResponseAction,
)

from app.models.incident_lifecycle import (
    IncidentStatusHistory,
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

            response = client.post(
                "/api/incidents",
                json={
                    "title": "[LAB] Lifecycle API test",
                    "description": "Synthetic laboratory investigation.",
                    "severity": "high",
                    "risk_score": 68,
                    "source_ip": "192.168.50.20",
                },
            )

            assert response.status_code == 201

            incident_id = response.json()["id"]

            yield client, engine, incident_id

    finally:

        engine.dispose()


def change_status(
    client,
    incident_id,
    status,
    **changes,
):

    return client.patch(
        f"/api/incidents/{incident_id}/status",
        json={
            "status": status,
            **changes,
        },
    )


def count_rows(engine, model):

    with Session(engine) as db:

        return db.scalar(
            select(func.count())
            .select_from(model)
        )


def audit_count(engine):

    with Session(engine) as db:

        return db.scalar(
            select(func.count())
            .select_from(AuditLog)
            .where(
                AuditLog.action == "incident.updated"
            )
        )


def test_get_lifecycle_options(environment):

    client, _engine, incident_id = environment

    response = client.get(
        f"/api/incidents/{incident_id}/lifecycle"
    )

    assert response.status_code == 200

    result = response.json()

    assert result["status"] == "open"

    options = {
        item["target_status"]: item["reason_required"]
        for item in result["allowed_transitions"]
    }

    assert options == {
        "investigating": False,
        "resolved": True,
        "false_positive": True,
    }


def test_investigate_then_resolve(environment):

    client, engine, incident_id = environment

    response = change_status(
        client,
        incident_id,
        "investigating",
        expected_status="open",
    )

    assert response.status_code == 200

    assert response.json()["status"] == "investigating"

    response = change_status(
        client,
        incident_id,
        "resolved",
        expected_status="investigating",
        reason="Laboratory investigation completed.",
    )

    assert response.status_code == 200

    assert response.json()["status"] == "resolved"

    assert response.json()["resolved_at"] is not None

    history = client.get(
        f"/api/incidents/{incident_id}/status-history"
    ).json()

    assert history["total"] == 2

    assert history["items"][0][
        "transition_type"
    ] == "resolve"

    assert history["items"][1][
        "transition_type"
    ] == "triage"

    assert audit_count(engine) == 2

    assert count_rows(engine, FirewallPolicy) == 0

    assert count_rows(engine, ResponseAction) == 0


def test_closure_requires_reason(environment):

    client, engine, incident_id = environment

    for status in [
        "resolved",
        "false_positive",
    ]:

        response = change_status(
            client,
            incident_id,
            status,
            reason="   ",
        )

        assert response.status_code == 422

        assert response.json()["detail"][
            "code"
        ] == "reason_required"

    assert count_rows(
        engine,
        IncidentStatusHistory,
    ) == 0

    assert audit_count(engine) == 0


def test_reopen_incident(environment):

    client, engine, incident_id = environment

    response = change_status(
        client,
        incident_id,
        "resolved",
        reason="Initial review completed.",
    )

    assert response.status_code == 200

    response = change_status(
        client,
        incident_id,
        "open",
    )

    assert response.status_code == 422

    response = change_status(
        client,
        incident_id,
        "open",
        expected_status="resolved",
        reason="Additional evidence discovered.",
    )

    assert response.status_code == 200

    assert response.json()["status"] == "open"

    assert response.json()["resolved_at"] is None

    assert count_rows(
        engine,
        IncidentStatusHistory,
    ) == 2


def test_invalid_closed_transition(environment):

    client, engine, incident_id = environment

    response = change_status(
        client,
        incident_id,
        "resolved",
        reason="Lab review completed.",
    )

    assert response.status_code == 200

    response = change_status(
        client,
        incident_id,
        "false_positive",
        reason="Classification changed.",
    )

    assert response.status_code == 409

    assert response.json()["detail"][
        "code"
    ] == "invalid_transition"

    assert count_rows(
        engine,
        IncidentStatusHistory,
    ) == 1


def test_stale_status_conflict(environment):

    client, engine, incident_id = environment

    response = change_status(
        client,
        incident_id,
        "investigating",
        expected_status="open",
    )

    assert response.status_code == 200

    response = change_status(
        client,
        incident_id,
        "resolved",
        expected_status="open",
        reason="Investigation finished.",
    )

    assert response.status_code == 409

    assert response.json()["detail"][
        "code"
    ] == "stale_status"

    assert count_rows(
        engine,
        IncidentStatusHistory,
    ) == 1


def test_idempotent_status_request(environment):

    client, engine, incident_id = environment

    before = client.get(
        f"/api/incidents/{incident_id}"
    ).json()

    response = change_status(
        client,
        incident_id,
        "open",
    )

    assert response.status_code == 200

    assert response.json()["updated_at"] == before["updated_at"]

    assert count_rows(
        engine,
        IncidentStatusHistory,
    ) == 0

    assert audit_count(engine) == 0


def test_invalid_requests_and_missing_incidents(environment):

    client, _engine, incident_id = environment

    response = change_status(
        client,
        incident_id,
        "invalid",
    )

    assert response.status_code == 422

    response = change_status(
        client,
        incident_id,
        "investigating",
        reason="a" * 1001,
    )

    assert response.status_code == 422

    response = change_status(
        client,
        99999,
        "investigating",
    )

    assert response.status_code == 404

    for endpoint in [
        "/api/incidents/99999/lifecycle",
        "/api/incidents/99999/status-history",
    ]:

        assert client.get(
            endpoint
        ).status_code == 404


def test_history_pagination(environment):

    client, _engine, incident_id = environment

    transitions = [
        (
            "investigating",
            "Review started.",
        ),
        (
            "resolved",
            "Review finished.",
        ),
        (
            "open",
            "Review reopened.",
        ),
    ]

    for target, reason in transitions:

        response = change_status(
            client,
            incident_id,
            target,
            reason=reason,
        )

        assert response.status_code == 200

    url = f"/api/incidents/{incident_id}/status-history"

    response = client.get(
        url,
        params={
            "limit": 1,
            "offset": 0,
        },
    )

    assert response.status_code == 200

    result = response.json()

    assert result["total"] == 3

    assert len(result["items"]) == 1

    assert result["items"][0][
        "transition_type"
    ] == "reopen"

    response = client.get(
        url,
        params={
            "limit": 1,
            "offset": 1,
        },
    )

    assert response.status_code == 200

    assert response.json()["items"][0][
        "transition_type"
    ] == "resolve"


def test_rollback_on_audit_failure(
    environment,
    monkeypatch,
):

    client, engine, incident_id = environment

    def failing_audit(*args, **kwargs):

        raise SQLAlchemyError(
            "Synthetic audit failure."
        )

    monkeypatch.setattr(
        lifecycle_engine,
        "add_audit",
        failing_audit,
    )

    response = change_status(
        client,
        incident_id,
        "investigating",
    )

    assert response.status_code == 500

    with Session(engine) as db:

        incident = db.get(
            Incident,
            incident_id,
        )

        assert incident.status == "open"

    assert count_rows(
        engine,
        IncidentStatusHistory,
    ) == 0

    assert audit_count(engine) == 0
