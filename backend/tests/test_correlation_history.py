from datetime import datetime, timedelta, timezone

import pytest

from fastapi import FastAPI
from fastapi.testclient import TestClient

from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.database.base import Base
from app.database.session import get_db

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
)

from app.models.security_event import SecurityEvent
from app.models.correlation import CorrelationRecord

from app.api.correlation_history import router

from app.correlation.database_correlation import (
    correlate_security_events,
)

from app.correlation.correlation_persistence import (
    persist_correlation_results,
)


START = datetime(
    2025, 10, 10, 8, 0,
    tzinfo=timezone.utc,
)

END = START + timedelta(minutes=5)


@pytest.fixture
def environment():

    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    Base.metadata.create_all(bind=engine)

    app = FastAPI()
    app.include_router(router)

    def override_db():
        with Session(engine) as db:
            yield db

    app.dependency_overrides[get_db] = override_db

    try:
        with TestClient(app) as client:
            yield client, engine

    finally:
        engine.dispose()


def add_event(
    db,
    offset,
    *,
    source_ip="192.168.50.20",
    source="manual_test",
    severity="high",
):

    db.add(
        SecurityEvent(
            title="Synthetic correlation history test",
            event_type="port_scan",
            severity=severity,
            source_ip=source_ip,
            destination_ip="192.168.50.10",
            source=source,
            status="new",
            detected_at=(
                START + timedelta(seconds=offset)
            ),
        )
    )


def analyze_and_save(db):

    result = correlate_security_events(
        db,
        start_at=START,
        end_at=END,
    )

    return persist_correlation_results(db, result)


@pytest.fixture
def seeded(environment):

    client, engine = environment

    with Session(engine) as db:

        add_event(db, 10)
        add_event(db, 30)
        db.commit()

        first = analyze_and_save(db)
        old_id = first["imported_snapshot_ids"][0]

        add_event(db, 50)
        db.commit()

        second = analyze_and_save(db)
        latest_id = second["imported_snapshot_ids"][0]

        for offset in (20, 40):

            add_event(
                db,
                offset,
                source_ip="192.168.50.30",
                source="suricata_eve_offline",
                severity="critical",
            )

            add_event(
                db,
                offset,
                source_ip="192.168.50.40",
                severity="medium",
            )

        db.commit()

        analyze_and_save(db)

        old = db.get(CorrelationRecord, old_id)

        latest = db.get(CorrelationRecord, latest_id)

        old.created_at = START

        latest.created_at = START + timedelta(seconds=1)

        db.commit()

        medium_id = db.scalar(
            select(CorrelationRecord.snapshot_id)
            .where(
                CorrelationRecord.source_ip
                == "192.168.50.40"
            )
        )

    return client, old_id, latest_id, medium_id


def test_empty_history(environment):

    client, engine = environment

    groups = client.get("/api/correlation/groups")
    recommendations = client.get("/api/correlation/recommendations")
    summary = client.get("/api/correlation/summary")

    assert groups.status_code == 200
    assert groups.json()["total"] == 0
    assert recommendations.json()["total"] == 0
    assert summary.json()["total_groups"] == 0


def test_latest_snapshots_default(seeded):

    client, old_id, latest_id, medium_id = seeded

    response = client.get("/api/correlation/groups")

    assert response.status_code == 200

    result = response.json()

    assert result["total"] == 3

    ids = [
        item["snapshot_id"]
        for item in result["items"]
    ]

    assert old_id not in ids
    assert latest_id in ids

    assert all(
        item["is_latest_saved"]
        for item in result["items"]
    )


def test_include_historical_snapshots(seeded):

    client, old_id, latest_id, medium_id = seeded

    response = client.get(
        "/api/correlation/groups?latest_only=false"
    )

    assert response.status_code == 200

    result = response.json()

    assert result["total"] == 4

    old = next(
        item for item in result["items"]
        if item["snapshot_id"] == old_id
    )

    assert old["is_latest_saved"] is False


def test_group_pagination(seeded):

    client, *_ = seeded

    response = client.get(
        "/api/correlation/groups?offset=1&limit=1"
    )

    assert response.status_code == 200

    result = response.json()

    assert result["total"] == 3
    assert len(result["items"]) == 1
    assert result["offset"] == 1


def test_group_filters(seeded):

    client, *_ = seeded

    response = client.get(
        "/api/correlation/groups",
        params={
            "source": "manual_test",
            "source_ip": "192.168.50.20",
            "risk_level": "high",
        },
    )

    assert response.status_code == 200
    assert response.json()["total"] == 1


def test_group_detail(seeded):

    client, old_id, latest_id, medium_id = seeded

    response = client.get(
        f"/api/correlation/groups/{latest_id}"
    )

    assert response.status_code == 200

    result = response.json()

    assert result["event_count"] == 3
    assert result["risk_score"] == 71
    assert len(result["details"]["event_ids"]) == 3
    assert result["recommendation"]["is_test_data"] is True

    assert (
        result["recommendation"]["review_status"]
        == "pending_review"
    )


def test_medium_group_has_no_recommendation(seeded):

    client, old_id, latest_id, medium_id = seeded

    response = client.get(
        f"/api/correlation/groups/{medium_id}"
    )

    assert response.status_code == 200
    assert response.json()["risk_level"] == "medium"
    assert response.json()["recommendation"] is None


def test_summary(seeded):

    client, *_ = seeded

    response = client.get("/api/correlation/summary")

    assert response.status_code == 200

    result = response.json()

    assert result["total_groups"] == 3
    assert result["total_snapshots"] == 4
    assert result["historical_snapshots"] == 1

    assert result["latest_risk_level_counts"] == {
        "info": 0,
        "low": 0,
        "medium": 1,
        "high": 1,
        "critical": 1,
    }

    assert result["total_recommendation_snapshots"] == 3
    assert result["latest_recommendations"] == 2
    assert result["latest_lab_recommendations"] == 1
    assert result["latest_analyst_recommendations"] == 1
    assert result["latest_pending_reviews"] == 2


def test_recommendation_filters_and_history(seeded):

    client, *_ = seeded

    latest = client.get(
        "/api/correlation/recommendations"
    )

    history = client.get(
        "/api/correlation/recommendations?latest_only=false"
    )

    lab = client.get(
        "/api/correlation/recommendations",
        params={"recommendation_type": "lab_review"},
    )

    assert latest.status_code == 200

    assert latest.json()["total"] == 2
    assert history.json()["total"] == 3
    assert lab.json()["total"] == 1
    assert lab.json()["items"][0]["is_test_data"] is True


def test_missing_and_invalid_snapshot(environment):

    client, engine = environment

    missing = client.get(
        "/api/correlation/groups/" + "0" * 64
    )

    invalid = client.get(
        "/api/correlation/groups/invalid"
    )

    assert missing.status_code == 404
    assert invalid.status_code == 422


def test_invalid_filters(environment):

    client, engine = environment

    for query in (
        "limit=0",
        "limit=501",
        "offset=-1",
        "risk_level=invalid",
        "source_ip=invalid",
        "source=live_wifi",
    ):

        response = client.get(
            f"/api/correlation/groups?{query}"
        )

        assert response.status_code == 422


def test_main_router_registration():

    from app.main import app

    paths = app.openapi()["paths"]

    assert "/api/correlation/groups" in paths
    assert "/api/correlation/summary" in paths
    assert "/api/correlation/groups/{snapshot_id}" in paths
    assert "/api/correlation/recommendations" in paths
