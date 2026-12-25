import pytest

from fastapi.testclient import TestClient

from sqlalchemy import create_engine, event, func, select
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app import main as main_module

from app.database.base import Base
from app.database.session import get_db

from app.models.traffic_flow import TrafficFlow

from scripts.seed_anomaly_demo import (
    START,
    REFERENCE_CUTOFF,
    OBSERVATION_END,
    generate_demo_flows,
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

        cursor = connection.cursor()

        cursor.execute("PRAGMA foreign_keys=ON")

        cursor.close()

    def initialize_test_database():

        Base.metadata.create_all(bind=engine)

    def override_db():

        with Session(engine) as db:

            yield db

    monkeypatch.setattr(
        main_module,
        "init_db",
        initialize_test_database,
    )

    monkeypatch.setattr(
        main_module,
        "engine",
        engine,
    )

    app = main_module.app

    monkeypatch.setitem(
        app.dependency_overrides,
        get_db,
        override_db,
    )

    try:

        with TestClient(app) as client:

            with Session(engine) as db:

                db.add_all([
                    TrafficFlow(**values)
                    for values in generate_demo_flows()
                ])

                db.commit()

            yield client, engine

    finally:

        engine.dispose()


def analysis_request(persist=False):

    return {
        "source": "manual_test",
        "reference_start": START.isoformat(),
        "reference_cutoff": REFERENCE_CUTOFF.isoformat(),
        "observation_end": OBSERVATION_END.isoformat(),
        "window_seconds": 60,
        "persist": persist,
    }


def count_records(engine, table_name):

    table = Base.metadata.tables[table_name]

    with engine.connect() as connection:

        return connection.scalar(
            select(func.count()).select_from(table)
        )


def test_full_anomaly_pipeline(environment):

    client, engine = environment

    preview = client.post(
        "/api/anomalies/analyze",
        json=analysis_request(),
    )

    assert preview.status_code == 200

    result = preview.json()

    assert result["mode"] == "preview"

    assert result["feature_extraction"]["processed_flows"] == 12

    assert result["baseline"]["reference_windows"] == 10

    assert result["baseline"]["ready_profiles"] == 1

    assert result["detection"]["normal_windows"] == 1

    assert result["detection"]["anomalous_windows"] == 1

    assert result["detection"]["insufficient_data_windows"] == 0

    assert result["generated_events"] == 1

    assert count_records(engine, "security_events") == 0

    assert count_records(engine, "behavioral_anomalies") == 0

    saved = client.post(
        "/api/anomalies/analyze",
        json=analysis_request(persist=True),
    )

    assert saved.status_code == 200

    persistence = saved.json()["persistence"]

    assert persistence["imported_count"] == 1

    event_id = persistence["imported_event_ids"][0]

    history = client.get("/api/anomalies")

    assert history.status_code == 200

    assert history.json()["total"] == 1

    detail = client.get(
        f"/api/anomalies/{event_id}"
    )

    assert detail.status_code == 200

    record = detail.json()

    assert record["baseline_sample_count"] == 10

    assert record["findings"][0]["metric"] == "total_bytes"

    assert record["findings"][0]["observed_value"] == 50000

    assert record["findings"][0]["baseline_median"] == 1024

    assert record["findings"][0]["upper_threshold"] == 4608

    security_event = client.get(
        f"/api/security/events/{event_id}"
    )

    assert security_event.status_code == 200

    assert (
        security_event.json()["source"]
        == "behavioral_anomaly_offline"
    )

    assert security_event.json()["risk_score"] is None

    summary = client.get(
        "/api/anomalies/summary"
    )

    assert summary.status_code == 200

    assert summary.json()["total_anomalies"] == 1


def test_repeated_analysis_is_idempotent(environment):

    client, engine = environment

    request = analysis_request(persist=True)

    first = client.post(
        "/api/anomalies/analyze",
        json=request,
    )

    second = client.post(
        "/api/anomalies/analyze",
        json=request,
    )

    assert first.status_code == 200

    assert second.status_code == 200

    assert first.json()["persistence"]["imported_count"] == 1

    assert second.json()["persistence"]["imported_count"] == 0

    assert second.json()["persistence"]["duplicate_count"] == 1

    assert count_records(engine, "security_events") == 1

    assert count_records(engine, "behavioral_anomalies") == 1


def test_no_automatic_response(environment):

    client, engine = environment

    protected_tables = [
        "incidents",
        "firewall_policies",
        "response_actions",
    ]

    before = {
        table: count_records(engine, table)
        for table in protected_tables
    }

    response = client.post(
        "/api/anomalies/analyze",
        json=analysis_request(persist=True),
    )

    assert response.status_code == 200

    assert response.json()["persistence"]["imported_count"] == 1

    after = {
        table: count_records(engine, table)
        for table in protected_tables
    }

    assert before == after


def test_dataset_and_lab_isolation(environment):

    client, engine = environment

    sample = generate_demo_flows()[0]

    other_dataset = {
        **sample,
        "source": "synthetic_pcap",
    }

    outside_lab = {
        **sample,
        "source_ip": "198.51.100.20",
    }

    with Session(engine) as db:

        db.add_all([
            TrafficFlow(**other_dataset),
            TrafficFlow(**outside_lab),
        ])

        db.commit()

    response = client.post(
        "/api/anomalies/analyze",
        json=analysis_request(),
    )

    assert response.status_code == 200

    result = response.json()

    assert result["feature_extraction"]["input_flows"] == 13

    assert result["feature_extraction"]["processed_flows"] == 12

    assert (
        result["feature_extraction"]["ignored_outside_lab"]
        == 1
    )

    assert result["generated_events"] == 1


def test_invalid_request_has_no_side_effects(environment):

    client, engine = environment

    request = analysis_request(persist=True)

    request["reference_cutoff"] = request["reference_start"]

    response = client.post(
        "/api/anomalies/analyze",
        json=request,
    )

    assert response.status_code == 422

    assert count_records(engine, "security_events") == 0

    assert count_records(engine, "behavioral_anomalies") == 0

    assert count_records(engine, "response_actions") == 0


def test_system_readiness(environment):

    client, engine = environment

    response = client.get(
        "/api/system/info"
    )

    assert response.status_code == 200

    result = response.json()

    assert (
        result["modules"]["anomaly_detection"]
        == "behavioral_offline_analysis_ready"
    )

    assert result["response_mode"] == "dry_run"
