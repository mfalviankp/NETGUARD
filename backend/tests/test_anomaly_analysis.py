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
)

from app.models.traffic_flow import TrafficFlow
from app.models.security_event import SecurityEvent
from app.models.behavioral_anomaly import BehavioralAnomaly

from app.api.anomalies import router

from app.detection import anomaly_analysis


START = datetime(
    2025, 10, 9, 8, 0,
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

    app.include_router(router)

    def override_db():

        with Session(engine) as session:

            yield session

    app.dependency_overrides[get_db] = override_db

    try:

        with TestClient(app) as client:

            yield client, engine

    finally:

        engine.dispose()


def request_body(**changes):

    data = {
        "source": "synthetic_pcap",
        "reference_start": START.isoformat(),
        "reference_cutoff": (
            START + timedelta(minutes=10)
        ).isoformat(),
        "observation_end": (
            START + timedelta(minutes=11)
        ).isoformat(),
        "window_seconds": 60,
        "persist": False,
    }

    data.update(changes)

    return data


def seed_traffic(
    engine,
    reference_samples=10,
    source="synthetic_pcap",
):

    with Session(engine) as db:

        for minute in range(reference_samples):

            start = START + timedelta(minutes=minute)

            db.add(
                TrafficFlow(
                    source_ip="192.168.50.20",
                    destination_ip="192.168.50.10",
                    source_port=50000,
                    destination_port=443,
                    protocol="TCP",
                    bytes_count=1024,
                    packets_count=10,
                    started_at=start,
                    ended_at=start + timedelta(seconds=5),
                    source=source,
                )
            )

        observation = START + timedelta(minutes=10)

        db.add(
            TrafficFlow(
                source_ip="192.168.50.20",
                destination_ip="192.168.50.10",
                source_port=50000,
                destination_port=443,
                protocol="TCP",
                bytes_count=50000,
                packets_count=10,
                started_at=observation,
                ended_at=observation + timedelta(seconds=5),
                source=source,
            )
        )

        db.commit()


def count_rows(engine, model):

    with Session(engine) as db:

        return db.scalar(
            select(func.count()).select_from(model)
        )


def test_no_data(environment):

    client, engine = environment

    response = client.post(
        "/api/anomalies/analyze",
        json=request_body(),
    )

    assert response.status_code == 200

    result = response.json()

    assert result["baseline"]["total_profiles"] == 0

    assert result["generated_events"] == 0


def test_ready_baseline_and_preview(environment):

    client, engine = environment

    seed_traffic(engine)

    response = client.post(
        "/api/anomalies/analyze",
        json=request_body(),
    )

    assert response.status_code == 200

    result = response.json()

    assert result["mode"] == "preview"

    assert result["baseline"]["ready_profiles"] == 1

    assert result["baseline"]["reference_windows"] == 10

    assert result["detection"]["anomalous_windows"] == 1

    assert result["generated_events"] == 1

    assert result["persistence"] is None

    assert count_rows(engine, SecurityEvent) == 0

    assert count_rows(engine, BehavioralAnomaly) == 0


def test_persist_and_deduplicate(environment):

    client, engine = environment

    seed_traffic(engine)

    body = request_body(persist=True)

    first = client.post(
        "/api/anomalies/analyze",
        json=body,
    )

    second = client.post(
        "/api/anomalies/analyze",
        json=body,
    )

    assert first.status_code == 200

    assert second.status_code == 200

    assert first.json()["persistence"]["imported_count"] == 1

    assert second.json()["persistence"]["duplicate_count"] == 1

    assert count_rows(engine, SecurityEvent) == 1

    assert count_rows(engine, BehavioralAnomaly) == 1


def test_insufficient_baseline(environment):

    client, engine = environment

    seed_traffic(
        engine,
        reference_samples=3,
    )

    response = client.post(
        "/api/anomalies/analyze",
        json=request_body(),
    )

    assert response.status_code == 200

    result = response.json()

    assert result["baseline"]["ready_profiles"] == 0

    assert result["detection"]["insufficient_data_windows"] == 1

    assert result["generated_events"] == 0


def test_source_isolation(environment):

    client, engine = environment

    seed_traffic(
        engine,
        source="manual_test",
    )

    response = client.post(
        "/api/anomalies/analyze",
        json=request_body(),
    )

    assert response.status_code == 200

    assert response.json()["feature_extraction"]["input_flows"] == 0


def test_invalid_window_boundary(environment):

    client, engine = environment

    response = client.post(
        "/api/anomalies/analyze",
        json=request_body(
            reference_start="2025-10-09T08:00:15Z",
        ),
    )

    assert response.status_code == 422


def test_reject_naive_timestamp(environment):

    client, engine = environment

    response = client.post(
        "/api/anomalies/analyze",
        json=request_body(
            reference_start="2025-10-09T08:00:00",
        ),
    )

    assert response.status_code == 422


def test_invalid_range(environment):

    client, engine = environment

    response = client.post(
        "/api/anomalies/analyze",
        json=request_body(
            reference_cutoff=START.isoformat(),
        ),
    )

    assert response.status_code == 422


def test_reject_unsupported_source(environment):

    client, engine = environment

    response = client.post(
        "/api/anomalies/analyze",
        json=request_body(
            source="live_wifi",
        ),
    )

    assert response.status_code == 422


def test_query_limit(environment, monkeypatch):

    client, engine = environment

    seed_traffic(engine)

    monkeypatch.setattr(
        anomaly_analysis,
        "MAX_QUERY_FLOWS",
        3,
    )

    response = client.post(
        "/api/anomalies/analyze",
        json=request_body(),
    )

    assert response.status_code == 422


def test_main_router_registration():

    from app.main import app

    assert (
        "/api/anomalies/analyze"
        in app.openapi()["paths"]
    )
