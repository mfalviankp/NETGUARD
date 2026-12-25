import hashlib

from datetime import datetime, timedelta, timezone

import pytest

from fastapi import FastAPI
from fastapi.testclient import TestClient

from sqlalchemy import create_engine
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

from app.models.security_event import SecurityEvent

from app.api.anomalies import router

from app.detection.anomaly_event_generator import (
    GeneratedAnomalyEvent,
)

from app.detection.anomaly_persistence import (
    persist_anomaly_events,
)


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

        with Session(engine) as db:

            yield db

    app.dependency_overrides[get_db] = override_db

    try:

        with TestClient(app) as client:

            yield client, engine

    finally:

        engine.dispose()


def make_event(
    minute,
    source="synthetic_pcap",
    source_ip="192.168.50.20",
):

    start = START + timedelta(minutes=minute)

    end = start + timedelta(minutes=1)

    fingerprint = hashlib.sha256(
        f"{source}:{source_ip}:{minute}".encode()
    ).hexdigest()

    return GeneratedAnomalyEvent(
        title=f"Behavioral anomaly on {source_ip}",
        description="Synthetic anomaly history test.",
        event_type="behavioral_anomaly",
        severity="low",
        source_ip=source_ip,
        traffic_source=source,
        detected_at=end,
        window_start=start,
        window_end=end,
        baseline_sample_count=20,
        fingerprint=fingerprint,
        findings=[
            {
                "metric": "flow_count",
                "event_type": "flow_count_spike",
                "unit": "flows",
                "observed_value": 100,
                "baseline_median": 10,
                "upper_threshold": 25,
                "anomaly_score": 12,
            }
        ],
    )


@pytest.fixture
def seeded(environment):

    client, engine = environment

    with Session(engine) as db:

        result = persist_anomaly_events(
            db,
            [
                make_event(0),
                make_event(1),
                make_event(
                    2,
                    source="manual_test",
                    source_ip="192.168.50.10",
                ),
            ],
        )

        manual = SecurityEvent(
            title="Additional manual event",
            event_type="manual_test",
            severity="info",
            source="manual_test",
            status="new",
        )

        db.add(manual)

        db.commit()

        manual_id = manual.id

    return (
        client,
        result["imported_event_ids"],
        manual_id,
    )


def test_empty_history_and_summary(environment):

    client, engine = environment

    history = client.get("/api/anomalies")

    summary = client.get("/api/anomalies/summary")

    assert history.status_code == 200

    assert history.json()["total"] == 0

    assert history.json()["items"] == []

    assert summary.status_code == 200

    assert summary.json()["total_anomalies"] == 0

    assert summary.json()["latest_detected_at"] is None


def test_history_order(seeded):

    client, ids, manual_id = seeded

    response = client.get("/api/anomalies")

    assert response.status_code == 200

    result = response.json()

    assert result["total"] == 3

    assert [
        item["security_event_id"]
        for item in result["items"]
    ] == list(reversed(ids))


def test_pagination(seeded):

    client, ids, manual_id = seeded

    response = client.get(
        "/api/anomalies?offset=1&limit=1"
    )

    result = response.json()

    assert response.status_code == 200

    assert result["total"] == 3

    assert result["offset"] == 1

    assert result["limit"] == 1

    assert len(result["items"]) == 1

    assert (
        result["items"][0]["security_event_id"]
        == ids[1]
    )


def test_source_filter(seeded):

    client, ids, manual_id = seeded

    response = client.get(
        "/api/anomalies?traffic_source=synthetic_pcap"
    )

    assert response.status_code == 200

    assert response.json()["total"] == 2


def test_ip_and_combined_filter(seeded):

    client, ids, manual_id = seeded

    response = client.get(
        "/api/anomalies?source_ip=192.168.50.20"
    )

    assert response.status_code == 200

    assert response.json()["total"] == 2

    combined = client.get(
        "/api/anomalies",
        params={
            "source_ip": "192.168.50.20",
            "traffic_source": "manual_test",
        },
    )

    assert combined.status_code == 200

    assert combined.json()["total"] == 0


def test_summary(seeded):

    client, ids, manual_id = seeded

    response = client.get("/api/anomalies/summary")

    assert response.status_code == 200

    result = response.json()

    assert result["total_anomalies"] == 3

    assert result["affected_source_ips"] == 2

    assert result["traffic_source_counts"] == {
        "manual_test": 1,
        "synthetic_pcap": 2,
    }

    assert result["latest_detected_at"].endswith(
        "+00:00"
    )

    filtered = client.get(
        "/api/anomalies/summary",
        params={"traffic_source": "manual_test"},
    )

    assert filtered.status_code == 200

    assert filtered.json()["total_anomalies"] == 1


def test_anomaly_detail(seeded):

    client, ids, manual_id = seeded

    response = client.get(
        f"/api/anomalies/{ids[0]}"
    )

    assert response.status_code == 200

    result = response.json()

    assert result["security_event_id"] == ids[0]

    assert result["baseline_sample_count"] == 20

    assert result["source_ip"] == "192.168.50.20"

    assert result["findings"][0]["observed_value"] == 100

    assert result["findings"][0]["upper_threshold"] == 25


def test_missing_and_manual_event(seeded):

    client, ids, manual_id = seeded

    missing = client.get(
        "/api/anomalies/999999"
    )

    manual = client.get(
        f"/api/anomalies/{manual_id}"
    )

    assert missing.status_code == 404

    assert manual.status_code == 404


def test_invalid_filters(environment):

    client, engine = environment

    for query in (
        "limit=0",
        "limit=501",
        "offset=-1",
        "traffic_source=live_wifi",
        "source_ip=invalid",
    ):

        response = client.get(
            f"/api/anomalies?{query}"
        )

        assert response.status_code == 422


def test_main_router_registration():

    from app.main import app

    paths = app.openapi()["paths"]

    assert "/api/anomalies" in paths

    assert "/api/anomalies/summary" in paths

    assert "/api/anomalies/{event_id}" in paths
