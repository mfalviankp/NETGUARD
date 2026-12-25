from datetime import datetime, timedelta, timezone

import pytest

from fastapi import FastAPI
from fastapi.testclient import TestClient

from sqlalchemy import create_engine, func, select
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

from app.api import correlation as correlation_api

from app.correlation import database_correlation


START = datetime(
    2025, 10, 10, 8, 0,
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

    Base.metadata.create_all(bind=engine)

    app = FastAPI()

    app.include_router(
        correlation_api.router
    )

    def override_db():

        with Session(engine) as db:

            yield db

    app.dependency_overrides[get_db] = override_db

    try:

        with TestClient(app) as client:

            yield client, engine

    finally:

        engine.dispose()


def request_body(**changes):

    body = {
        "start_at": START.isoformat(),
        "end_at": (
            START + timedelta(minutes=5)
        ).isoformat(),
        "source": "manual_test",
        "window_seconds": 300,
        "min_events": 2,
        "persist": False,
    }

    body.update(changes)

    return body


def seed_group(
    engine,
    source_ip="192.168.50.20",
    source="manual_test",
):

    with Session(engine) as db:

        for offset in (10, 30):

            db.add(
                SecurityEvent(
                    title="Synthetic correlation API test",
                    event_type="port_scan",
                    severity="high",
                    source_ip=source_ip,
                    destination_ip="192.168.50.10",
                    source=source,
                    status="new",
                    detected_at=(
                        START
                        + timedelta(seconds=offset)
                    ),
                )
            )

        db.commit()


def count_rows(engine, table_name):

    table = Base.metadata.tables[table_name]

    with engine.connect() as connection:

        return connection.scalar(
            select(func.count()).select_from(
                table
            )
        )


def test_correlation_preview(environment):

    client, engine = environment

    seed_group(engine)

    response = client.post(
        "/api/correlation/analyze",
        json=request_body(),
    )

    assert response.status_code == 200

    result = response.json()

    assert result["mode"] == "preview"

    assert result["group_count"] == 1

    assert result["groups"][0]["risk"]["risk_score"] == 68

    assert result["incident_recommendations"][
        "recommended_count"
    ] == 1

    assert result["persistence"] is None

    assert count_rows(
        engine,
        "correlation_groups",
    ) == 0

    assert count_rows(
        engine,
        "incident_recommendations",
    ) == 0


def test_persistence_and_deduplication(environment):

    client, engine = environment

    seed_group(engine)

    body = request_body(
        persist=True,
    )

    first = client.post(
        "/api/correlation/analyze",
        json=body,
    )

    second = client.post(
        "/api/correlation/analyze",
        json=body,
    )

    assert first.status_code == 200

    assert second.status_code == 200

    assert first.json()["mode"] == "persist"

    assert first.json()["persistence"]["imported_count"] == 1

    assert second.json()["persistence"]["duplicate_count"] == 1

    assert count_rows(
        engine,
        "correlation_groups",
    ) == 1

    assert count_rows(
        engine,
        "correlation_group_events",
    ) == 2

    assert count_rows(
        engine,
        "incident_recommendations",
    ) == 1

    assert count_rows(
        engine,
        "incidents",
    ) == 0

    assert count_rows(
        engine,
        "response_actions",
    ) == 0


def test_empty_analysis(environment):

    client, engine = environment

    response = client.post(
        "/api/correlation/analyze",
        json=request_body(),
    )

    assert response.status_code == 200

    assert response.json()["group_count"] == 0

    assert response.json()["incident_recommendations"][
        "recommended_count"
    ] == 0


def test_source_filter(environment):

    client, engine = environment

    seed_group(engine)

    seed_group(
        engine,
        source="suricata_eve_offline",
    )

    response = client.post(
        "/api/correlation/analyze",
        json=request_body(),
    )

    assert response.status_code == 200

    assert response.json()["input_events"] == 2

    assert response.json()["group_count"] == 1


def test_reject_naive_datetime(environment):

    client, engine = environment

    response = client.post(
        "/api/correlation/analyze",
        json=request_body(
            start_at="2025-10-10T08:00:00",
        ),
    )

    assert response.status_code == 422


def test_invalid_time_range(environment):

    client, engine = environment

    response = client.post(
        "/api/correlation/analyze",
        json=request_body(
            end_at=START.isoformat(),
        ),
    )

    assert response.status_code == 422


def test_invalid_window_alignment(environment):

    client, engine = environment

    response = client.post(
        "/api/correlation/analyze",
        json=request_body(
            start_at="2025-10-10T08:00:15Z",
        ),
    )

    assert response.status_code == 422


def test_invalid_source(environment):

    client, engine = environment

    response = client.post(
        "/api/correlation/analyze",
        json=request_body(
            source="live_wifi",
        ),
    )

    assert response.status_code == 422


def test_invalid_settings(environment):

    client, engine = environment

    for changes in (
        {"min_events": 1},
        {"min_events": 101},
        {"window_seconds": 0},
        {"window_seconds": 3601},
    ):

        response = client.post(
            "/api/correlation/analyze",
            json=request_body(**changes),
        )

        assert response.status_code == 422


def test_query_limit(environment, monkeypatch):

    client, engine = environment

    seed_group(engine)

    monkeypatch.setattr(
        database_correlation,
        "MAX_CORRELATION_EVENTS",
        1,
    )

    response = client.post(
        "/api/correlation/analyze",
        json=request_body(),
    )

    assert response.status_code == 422


def test_preview_limit_does_not_limit_persistence(
    environment,
    monkeypatch,
):

    client, engine = environment

    seed_group(
        engine,
        source_ip="192.168.50.20",
    )

    seed_group(
        engine,
        source_ip="192.168.50.30",
    )

    monkeypatch.setattr(
        correlation_api,
        "MAX_PREVIEW_GROUPS",
        1,
    )

    response = client.post(
        "/api/correlation/analyze",
        json=request_body(
            persist=True,
        ),
    )

    assert response.status_code == 200

    result = response.json()

    assert result["group_count"] == 2

    assert len(result["groups"]) == 1

    assert result["group_preview_truncated"] is True

    assert result["incident_recommendations"][
        "preview_truncated"
    ] is True

    assert result["persistence"]["imported_count"] == 2

    assert count_rows(
        engine,
        "correlation_groups",
    ) == 2

    assert count_rows(
        engine,
        "incident_recommendations",
    ) == 2


def test_main_router_registration():

    from app.main import app

    assert (
        "/api/correlation/analyze"
        in app.openapi()["paths"]
    )
