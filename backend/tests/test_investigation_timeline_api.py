from datetime import datetime, timezone

import pytest

from fastapi.testclient import TestClient

from sqlalchemy import (
    create_engine,
    event,
    func,
    select,
)

from sqlalchemy.orm import Session

from sqlalchemy.pool import StaticPool

import app.main as main_module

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
    incident_lifecycle,
)

from app.models.incident import Incident

from app.models.security_event import SecurityEvent

from app.models.foundation import (
    AuditLog,
    ResponseAction,
)

from app.models.incident_lifecycle import (
    IncidentStatusHistory,
)


def make_event(
    title,
    event_type,
    severity,
    source_ip,
    second,
):

    return SecurityEvent(
        title=title,
        description="Synthetic timeline API test.",
        event_type=event_type,
        severity=severity,
        source_ip=source_ip,
        destination_ip="192.168.50.10",
        protocol="TCP",
        source="manual_test",
        status="new",
        detected_at=datetime(
            2026,
            12,
            12,
            5,
            23,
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

    Base.metadata.create_all(
        bind=engine
    )

    with Session(engine) as db:

        events = [

            make_event(
                "LAB Port Scan",
                "port_scan",
                "high",
                "192.168.50.20",
                10,
            ),

            make_event(
                "LAB Authentication Failure",
                "authentication_failure",
                "medium",
                "192.168.50.20",
                20,
            ),

            make_event(
                "LAB Unrelated Event",
                "lab_validation",
                "low",
                "192.168.50.30",
                30,
            ),

        ]

        db.add_all(events)

        db.commit()

        unrelated_event_id = events[2].id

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

            snapshot_id = response.json()[
                "persistence"
            ]["imported_snapshot_ids"][0]

            response = client.post(
                f"/api/incidents/from-recommendation/{snapshot_id}",
                json={
                    "confirm": True,
                },
            )

            assert response.status_code == 201, response.text

            incident_id = response.json()[
                "incident"
            ]["id"]

            yield (
                client,
                engine,
                incident_id,
                unrelated_event_id,
            )

    finally:

        engine.dispose()


def get_timeline(
    environment,
    **params,
):

    client, _, incident_id, _ = environment

    response = client.get(
        f"/api/incidents/{incident_id}/timeline",
        params=params,
    )

    assert response.status_code == 200, response.text

    return response.json()


def count_rows(engine, model):

    with Session(engine) as db:

        return db.scalar(
            select(func.count())
            .select_from(model)
        )


def test_default_timeline(environment):

    result = get_timeline(environment)

    assert result["order"] == "asc"

    assert result["total"] == 5

    assert result["offset"] == 0

    assert result["limit"] == 50

    assert [
        item["kind"]
        for item in result["items"]
    ] == [
        "security_event",
        "security_event",
        "correlation_snapshot",
        "incident_recommendation",
        "incident_created",
    ]

    assert result["items"][2]["details"][
        "risk_score"
    ] == 68

    assert result["items"][3]["details"][
        "is_test_data"
    ] is True


def test_descending_order(environment):

    ascending = get_timeline(
        environment,
        order="asc",
    )

    descending = get_timeline(
        environment,
        order="desc",
    )

    ascending_ids = [
        item["entry_id"]
        for item in ascending["items"]
    ]

    descending_ids = [
        item["entry_id"]
        for item in descending["items"]
    ]

    assert descending_ids == list(
        reversed(ascending_ids)
    )


def test_pagination(environment):

    first = get_timeline(
        environment,
        limit=2,
        offset=0,
    )

    second = get_timeline(
        environment,
        limit=2,
        offset=2,
    )

    empty = get_timeline(
        environment,
        limit=2,
        offset=100,
    )

    assert first["total"] == 5

    assert second["total"] == 5

    assert len(first["items"]) == 2

    assert len(second["items"]) == 2

    assert {
        item["entry_id"]
        for item in first["items"]
    }.isdisjoint({
        item["entry_id"]
        for item in second["items"]
    })

    assert empty["total"] == 5

    assert empty["items"] == []


def test_filter_kind(environment):

    result = get_timeline(
        environment,
        kind="security_event",
    )

    assert result["total"] == 2

    assert all(
        item["kind"] == "security_event"
        for item in result["items"]
    )

    result = get_timeline(
        environment,
        kind="status_transition",
    )

    assert result["total"] == 0

    assert result["items"] == []


def test_lifecycle_transitions_in_timeline(environment):

    client, _, incident_id, _ = environment

    url = f"/api/incidents/{incident_id}/status"

    response = client.patch(
        url,
        json={
            "status": "investigating",
            "expected_status": "open",
            "reason": "Laboratory investigation initiated.",
        },
    )

    assert response.status_code == 200

    response = client.patch(
        url,
        json={
            "status": "resolved",
            "expected_status": "investigating",
            "reason": "Laboratory investigation completed.",
        },
    )

    assert response.status_code == 200

    result = get_timeline(
        environment,
        kind="status_transition",
    )

    assert result["total"] == 2

    assert [
        item["details"]["transition_type"]
        for item in result["items"]
    ] == [
        "triage",
        "resolve",
    ]

    assert result["items"][1]["description"] == (
        "Laboratory investigation completed."
    )

    assert result["items"][1]["details"][
        "actor"
    ] == "local"


def test_simulated_response_in_timeline(environment):

    _, engine, incident_id, _ = environment

    with Session(engine) as db:

        db.add(
            ResponseAction(
                incident_id=incident_id,
                target_ip="192.168.50.20",
                action="block_ip",
                mode="dry_run",
                status="simulated",
                reason="Synthetic dry-run validation.",
            )
        )

        db.commit()

    result = get_timeline(
        environment,
        kind="response_action",
    )

    assert result["total"] == 1

    item = result["items"][0]

    assert item["details"]["mode"] == "dry_run"

    assert item["details"]["status"] == "simulated"

    assert item["details"][
        "executed_on_firewall"
    ] is False


def test_manual_incident_isolation(environment):

    client, _, incident_id, event_id = environment

    response = client.post(
        "/api/incidents",
        json={
            "title": "[LAB] Separate manual incident",
            "severity": "low",
            "risk_score": 20,
            "event_ids": [
                event_id,
            ],
        },
    )

    assert response.status_code == 201

    manual_id = response.json()["id"]

    response = client.get(
        f"/api/incidents/{manual_id}/timeline"
    )

    assert response.status_code == 200

    result = response.json()

    assert result["total"] == 2

    assert result["items"][0]["details"][
        "event_id"
    ] == event_id

    assert result["items"][1]["details"][
        "origin"
    ] == "manual"

    response = client.get(
        f"/api/incidents/{incident_id}/timeline",
        params={
            "kind": "security_event",
        },
    )

    assert response.status_code == 200

    assert all(
        item["details"]["event_id"] != event_id
        for item in response.json()["items"]
    )


def test_invalid_query_parameters(environment):

    client, _, incident_id, _ = environment

    url = f"/api/incidents/{incident_id}/timeline"

    invalid_requests = [

        {"order": "invalid"},

        {"kind": "invalid"},

        {"offset": -1},

        {"limit": 0},

        {"limit": 201},

    ]

    for params in invalid_requests:

        response = client.get(
            url,
            params=params,
        )

        assert response.status_code == 422

    response = client.get(
        "/api/incidents/0/timeline"
    )

    assert response.status_code == 422


def test_missing_incident(environment):

    client, _, _, _ = environment

    response = client.get(
        "/api/incidents/99999/timeline"
    )

    assert response.status_code == 404

    assert response.json()["detail"][
        "code"
    ] == "not_found"


def test_timeline_read_only(environment):

    _, engine, incident_id, _ = environment

    before = {
        "incidents": count_rows(
            engine,
            Incident,
        ),
        "events": count_rows(
            engine,
            SecurityEvent,
        ),
        "audit": count_rows(
            engine,
            AuditLog,
        ),
        "history": count_rows(
            engine,
            IncidentStatusHistory,
        ),
        "responses": count_rows(
            engine,
            ResponseAction,
        ),
    }

    with Session(engine) as db:

        incident = db.get(
            Incident,
            incident_id,
        )

        before_status = incident.status

        before_updated_at = incident.updated_at

    get_timeline(environment)

    get_timeline(
        environment,
        order="desc",
        limit=2,
    )

    after = {
        "incidents": count_rows(
            engine,
            Incident,
        ),
        "events": count_rows(
            engine,
            SecurityEvent,
        ),
        "audit": count_rows(
            engine,
            AuditLog,
        ),
        "history": count_rows(
            engine,
            IncidentStatusHistory,
        ),
        "responses": count_rows(
            engine,
            ResponseAction,
        ),
    }

    assert before == after

    with Session(engine) as db:

        incident = db.get(
            Incident,
            incident_id,
        )

        assert incident.status == before_status

        assert incident.updated_at == before_updated_at
