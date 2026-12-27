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
    incident,
    security_event,
    traffic_flow,
    correlation,
)

from app.models.security_event import SecurityEvent


START = "2026-12-12T05:20:00Z"
END = "2026-12-12T05:30:00Z"


def analysis_payload(**changes):

    payload = {
        "start_at": START,
        "end_at": END,
        "source": "manual_test",
        "window_seconds": 300,
        "min_events": 2,
        "persist": False,
    }

    payload.update(changes)

    return payload


def create_event(
    *,
    event_type,
    severity,
    source_ip,
    destination_ip,
    minute,
    second,
    source="manual_test",
):

    return SecurityEvent(
        title=f"LAB {event_type}",
        description="Synthetic integration test event.",
        event_type=event_type,
        severity=severity,
        source_ip=source_ip,
        destination_ip=destination_ip,
        protocol="TCP",
        source=source,
        status="new",
        risk_score=None,
        detected_at=datetime(
            2026,
            12,
            12,
            5,
            minute,
            second,
            tzinfo=timezone.utc,
        ),
    )


@pytest.fixture
def integration_environment(monkeypatch):

    test_engine = create_engine(
        "sqlite://",
        connect_args={
            "check_same_thread": False,
        },
        poolclass=StaticPool,
    )

    @event.listens_for(test_engine, "connect")
    def enable_foreign_keys(connection, _record):

        cursor = connection.cursor()

        try:
            cursor.execute("PRAGMA foreign_keys=ON")

        finally:
            cursor.close()

    Base.metadata.create_all(bind=test_engine)

    with Session(test_engine) as db:

        db.add_all([
            create_event(
                event_type="port_scan",
                severity="high",
                source_ip="192.168.50.20",
                destination_ip="192.168.50.10",
                minute=23,
                second=56,
            ),
            create_event(
                event_type="authentication_failure",
                severity="medium",
                source_ip="192.168.50.20",
                destination_ip="192.168.50.10",
                minute=24,
                second=1,
            ),
            create_event(
                event_type="suspicious_connection",
                severity="critical",
                source_ip="192.168.50.10",
                destination_ip="203.0.113.50",
                minute=24,
                second=6,
            ),
        ])

        db.commit()

    def override_get_db():

        with Session(test_engine) as db:
            yield db

    monkeypatch.setattr(
        main_module,
        "init_db",
        lambda: None,
    )

    monkeypatch.setattr(
        main_module,
        "engine",
        test_engine,
    )

    monkeypatch.setitem(
        main_module.app.dependency_overrides,
        get_db,
        override_get_db,
    )

    try:

        with TestClient(main_module.app) as client:

            yield client, test_engine

    finally:

        test_engine.dispose()


def table_count(engine, table_name):

    table = Base.metadata.tables[table_name]

    with engine.connect() as connection:

        return connection.execute(
            select(func.count()).select_from(table)
        ).scalar_one()


def security_event_state(engine):

    with Session(engine) as db:

        rows = db.execute(
            select(
                SecurityEvent.id,
                SecurityEvent.status,
                SecurityEvent.risk_score,
            ).order_by(SecurityEvent.id)
        ).all()

        return [tuple(row) for row in rows]


def protected_state(engine):

    return {
        "security_events": security_event_state(engine),
        "incidents": table_count(engine, "incidents"),
        "firewall_policies": table_count(
            engine,
            "firewall_policies",
        ),
        "response_actions": table_count(
            engine,
            "response_actions",
        ),
    }


def run_analysis(client, **changes):

    response = client.post(
        "/api/correlation/analyze",
        json=analysis_payload(**changes),
    )

    assert response.status_code == 200, response.text

    return response.json()


def test_system_module_readiness(
    integration_environment,
):

    client, _engine = integration_environment

    response = client.get("/api/system/info")

    assert response.status_code == 200

    result = response.json()

    assert (
        result["modules"]["event_correlation"]
        == "offline_correlation_and_risk_scoring_ready"
    )

    assert result["response_mode"] == "dry_run"


def test_end_to_end_preview(
    integration_environment,
):

    client, engine = integration_environment

    before = protected_state(engine)

    result = run_analysis(client)

    assert result["mode"] == "preview"
    assert result["input_events"] == 3
    assert result["eligible_events"] == 3
    assert result["correlated_events"] == 2
    assert result["uncorrelated_events"] == 1
    assert result["group_count"] == 1

    group = result["groups"][0]

    assert group["source_ip"] == "192.168.50.20"
    assert group["event_count"] == 2
    assert group["risk"]["risk_score"] == 68
    assert group["risk"]["risk_level"] == "high"
    assert group["risk"]["is_test_data"] is True

    assert (
        group["risk"]["automatic_response_allowed"]
        is False
    )

    recommendations = result["incident_recommendations"]

    assert recommendations["recommended_count"] == 1

    recommendation = recommendations["recommendations"][0]

    assert recommendation["recommendation_type"] == "lab_review"
    assert recommendation["is_test_data"] is True

    assert result["persistence"] is None

    assert table_count(engine, "correlation_groups") == 0
    assert table_count(engine, "incident_recommendations") == 0

    assert protected_state(engine) == before


def test_end_to_end_persistence_and_history(
    integration_environment,
):

    client, engine = integration_environment

    before = protected_state(engine)

    result = run_analysis(
        client,
        persist=True,
    )

    persistence = result["persistence"]

    assert persistence["imported_count"] == 1
    assert persistence["duplicate_count"] == 0
    assert persistence["recommendations_saved"] == 1
    assert persistence["incidents_created"] == 0

    assert persistence["automatic_response_allowed"] is False

    response = client.get("/api/correlation/groups")

    assert response.status_code == 200

    history = response.json()

    assert history["total"] == 1

    group = history["items"][0]

    assert group["source_ip"] == "192.168.50.20"
    assert group["risk_score"] == 68
    assert group["is_latest_saved"] is True

    snapshot_id = group["snapshot_id"]

    response = client.get(
        f"/api/correlation/groups/{snapshot_id}"
    )

    assert response.status_code == 200

    detail = response.json()

    assert detail["snapshot_id"] == snapshot_id

    assert sorted(
        detail["details"]["event_ids"]
    ) == [1, 2]

    assert detail["recommendation"] is not None

    assert (
        detail["recommendation"]["recommendation_type"]
        == "lab_review"
    )

    assert table_count(engine, "correlation_groups") == 1

    assert table_count(
        engine,
        "correlation_group_events",
    ) == 2

    assert protected_state(engine) == before


def test_end_to_end_duplicate_prevention(
    integration_environment,
):

    client, engine = integration_environment

    first = run_analysis(
        client,
        persist=True,
    )

    second = run_analysis(
        client,
        persist=True,
    )

    assert first["persistence"]["imported_count"] == 1

    assert second["persistence"]["imported_count"] == 0
    assert second["persistence"]["duplicate_count"] == 1
    assert second["persistence"]["recommendations_saved"] == 0

    assert table_count(engine, "correlation_groups") == 1

    assert table_count(
        engine,
        "incident_recommendations",
    ) == 1

    assert table_count(
        engine,
        "correlation_group_events",
    ) == 2


def test_end_to_end_summary_and_recommendations(
    integration_environment,
):

    client, _engine = integration_environment

    run_analysis(
        client,
        persist=True,
    )

    response = client.get("/api/correlation/summary")

    assert response.status_code == 200

    summary = response.json()

    assert summary["total_groups"] == 1
    assert summary["total_snapshots"] == 1
    assert summary["historical_snapshots"] == 0

    assert summary["latest_risk_level_counts"]["high"] == 1

    assert summary["latest_recommendations"] == 1
    assert summary["latest_lab_recommendations"] == 1
    assert summary["latest_analyst_recommendations"] == 0
    assert summary["latest_pending_reviews"] == 1

    response = client.get(
        "/api/correlation/recommendations",
        params={
            "recommendation_type": "lab_review",
        },
    )

    assert response.status_code == 200

    recommendations = response.json()

    assert recommendations["total"] == 1

    recommendation = recommendations["items"][0]

    assert recommendation["review_status"] == "pending_review"
    assert recommendation["risk_score"] == 68
    assert recommendation["is_test_data"] is True


def test_end_to_end_snapshot_versioning(
    integration_environment,
):

    client, engine = integration_environment

    run_analysis(
        client,
        persist=True,
    )

    original = client.get(
        "/api/correlation/groups"
    ).json()["items"][0]

    with Session(engine) as db:

        db.add(
            create_event(
                event_type="suspicious_connection",
                severity="medium",
                source_ip="192.168.50.20",
                destination_ip="192.168.50.1",
                minute=24,
                second=30,
            )
        )

        db.commit()

    result = run_analysis(
        client,
        persist=True,
    )

    assert result["persistence"]["imported_count"] == 1
    assert result["persistence"]["duplicate_count"] == 0

    response = client.get(
        "/api/correlation/groups",
        params={
            "latest_only": True,
        },
    )

    assert response.status_code == 200

    latest = response.json()

    assert latest["total"] == 1

    current = latest["items"][0]

    assert current["fingerprint"] == original["fingerprint"]
    assert current["snapshot_id"] != original["snapshot_id"]
    assert current["event_count"] == 3
    assert current["risk_score"] == 71

    response = client.get(
        "/api/correlation/groups",
        params={
            "latest_only": False,
        },
    )

    assert response.status_code == 200

    history = response.json()

    assert history["total"] == 2

    assert sum(
        item["is_latest_saved"]
        for item in history["items"]
    ) == 1

    summary = client.get(
        "/api/correlation/summary"
    ).json()

    assert summary["total_groups"] == 1
    assert summary["total_snapshots"] == 2
    assert summary["historical_snapshots"] == 1


def test_end_to_end_validation_and_filters(
    integration_environment,
):

    client, engine = integration_environment

    response = client.post(
        "/api/correlation/analyze",
        json=analysis_payload(
            end_at=START,
            persist=True,
        ),
    )

    assert response.status_code == 422

    assert table_count(
        engine,
        "correlation_groups",
    ) == 0

    run_analysis(
        client,
        persist=True,
    )

    matching = client.get(
        "/api/correlation/groups",
        params={
            "source": "manual_test",
            "source_ip": "192.168.50.20",
            "risk_level": "high",
        },
    )

    assert matching.status_code == 200
    assert matching.json()["total"] == 1

    non_matching = client.get(
        "/api/correlation/groups",
        params={
            "risk_level": "critical",
        },
    )

    assert non_matching.status_code == 200
    assert non_matching.json()["total"] == 0


def test_end_to_end_source_isolation(
    integration_environment,
):

    client, engine = integration_environment

    with Session(engine) as db:

        db.add_all([
            create_event(
                event_type="synthetic_event_a",
                severity="high",
                source_ip="192.168.50.20",
                destination_ip="192.168.50.10",
                minute=23,
                second=10,
                source="synthetic_pcap",
            ),
            create_event(
                event_type="synthetic_event_b",
                severity="medium",
                source_ip="192.168.50.20",
                destination_ip="192.168.50.10",
                minute=23,
                second=20,
                source="synthetic_pcap",
            ),
        ])

        db.commit()

    before = protected_state(engine)

    result = run_analysis(
        client,
        source=None,
    )

    assert result["input_events"] == 5
    assert result["group_count"] == 2
    assert result["correlated_events"] == 4

    groups = result["groups"]

    assert {
        group["source"] for group in groups
    } == {
        "manual_test",
        "synthetic_pcap",
    }

    assert all(
        group["event_count"] == 2
        for group in groups
    )

    event_ids = [
        set(group["event_ids"])
        for group in groups
    ]

    assert event_ids[0].isdisjoint(event_ids[1])

    assert table_count(
        engine,
        "correlation_groups",
    ) == 0

    assert protected_state(engine) == before
