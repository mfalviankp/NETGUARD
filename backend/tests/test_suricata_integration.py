import json

import pytest

from fastapi.testclient import TestClient

from sqlalchemy import (
    create_engine,
    event,
    func,
    select,
    text
)

from sqlalchemy.engine import URL

from sqlalchemy.orm import Session

import app.main as main_module

from app.database.base import Base

from app.database.session import get_db

from app.models.security_event import SecurityEvent

from app.models.suricata_import import (
    SuricataImportedAlert
)

from app.collectors import suricata_importer

from app.collectors.suricata_importer import (
    import_eve_file
)


@pytest.fixture
def integration(tmp_path, monkeypatch):

    database = tmp_path / "integration.db"

    engine = create_engine(
        URL.create(
            "sqlite",
            database=str(database)
        ),
        connect_args={
            "check_same_thread": False
        }
    )

    @event.listens_for(engine, "connect")
    def enable_foreign_keys(connection, _record):

        cursor = connection.cursor()

        try:

            cursor.execute(
                "PRAGMA foreign_keys=ON"
            )

        finally:

            cursor.close()

    def initialize():

        Base.metadata.create_all(
            bind=engine
        )

    def override_get_db():

        with Session(
            engine,
            autoflush=False
        ) as db:

            yield db

    monkeypatch.setattr(
        main_module,
        "init_db",
        initialize
    )

    monkeypatch.setattr(
        main_module,
        "engine",
        engine
    )

    monkeypatch.setitem(
        main_module.app.dependency_overrides,
        get_db,
        override_get_db
    )

    try:

        with TestClient(main_module.app) as client:

            yield client, engine

    finally:

        engine.dispose()


def create_alert():

    return {
        "timestamp": "2025-10-09T15:53:20+0700",
        "event_type": "alert",
        "src_ip": "192.168.50.20",
        "dest_ip": "192.168.50.10",
        "proto": "ICMP",

        "alert": {
            "signature_id": 1000101,
            "signature": "NETGUARD LAB ICMP Echo Request",
            "severity": 3,
            "action": "allowed",
            "category": ""
        }
    }


def write_events(path, events):

    path.write_text(
        "\n".join(
            json.dumps(event)
            for event in events
        ) + "\n",
        encoding="utf-8"
    )


def test_full_pipeline_and_api(
    integration,
    tmp_path
):

    client, engine = integration

    path = tmp_path / "eve.json"

    write_events(
        path,
        [
            create_alert(),
            {"event_type": "flow"},
            {"event_type": "stats"}
        ]
    )

    with Session(engine) as db:

        result = import_eve_file(db, path)

        assert result["imported_count"] == 1
        assert result["non_alert_events"] == 2

    response = client.get(
        "/api/security/events"
    )

    assert response.status_code == 200

    events = response.json()

    assert len(events) == 1

    security_event = events[0]

    assert security_event["event_type"] == "lab_validation"

    assert security_event["severity"] == "low"

    assert security_event["source"] == "suricata_eve_offline"

    assert security_event["signature_id"] == 1000101

    assert security_event["risk_score"] is None

    event_id = security_event["id"]

    detail = client.get(
        f"/api/security/events/{event_id}"
    )

    assert detail.status_code == 200

    assert detail.json()["signature_id"] == 1000101

    filtered = client.get(
        "/api/security/events",
        params={"severity": "low"}
    )

    assert len(filtered.json()) == 1

    critical = client.get(
        "/api/security/events",
        params={"severity": "critical"}
    )

    assert critical.json() == []


def test_duplicate_import_api_summary(
    integration,
    tmp_path
):

    client, engine = integration

    path = tmp_path / "eve.json"

    write_events(path, [create_alert()])

    with Session(engine) as db:

        first = import_eve_file(db, path)

        second = import_eve_file(db, path)

        assert first["imported_count"] == 1

        assert second["imported_count"] == 0
        assert second["duplicate_count"] == 1

        ledger_count = db.scalar(
            select(func.count()).select_from(
                SuricataImportedAlert
            )
        )

        assert ledger_count == 1

    response = client.get(
        "/api/security/events/summary"
    )

    assert response.status_code == 200

    summary = response.json()

    assert summary["total_events"] == 1

    assert summary["severity_counts"]["low"] == 1


def test_invalid_alert_and_no_automatic_response(
    integration,
    tmp_path
):

    client, engine = integration

    path = tmp_path / "eve.json"

    invalid = create_alert()

    invalid["src_ip"] = "invalid"

    write_events(
        path,
        [
            invalid,
            create_alert()
        ]
    )

    with Session(engine) as db:

        result = import_eve_file(
            db,
            path
        )

        assert result["rejected_count"] == 1
        assert result["imported_count"] == 1

        incidents = db.execute(
            text("SELECT COUNT(*) FROM incidents")
        ).scalar_one()

        responses = db.execute(
            text("SELECT COUNT(*) FROM response_actions")
        ).scalar_one()

        assert incidents == 0
        assert responses == 0

    response = client.get(
        "/api/security/events"
    )

    assert len(response.json()) == 1


def test_integration_transaction_rollback(
    integration,
    tmp_path,
    monkeypatch
):

    client, engine = integration

    path = tmp_path / "eve.json"

    first = create_alert()
    second = create_alert()

    second["timestamp"] = "2025-10-09T15:54:20+0700"

    write_events(path, [first, second])

    original = suricata_importer._to_security_event

    calls = 0

    def fail_on_second(event):

        nonlocal calls

        calls += 1

        if calls == 2:

            raise RuntimeError(
                "Integration rollback test"
            )

        return original(event)

    monkeypatch.setattr(
        suricata_importer,
        "_to_security_event",
        fail_on_second
    )

    with Session(engine) as db:

        with pytest.raises(
            RuntimeError,
            match="Integration rollback test"
        ):

            import_eve_file(
                db,
                path
            )

        assert db.scalar(
            select(func.count()).select_from(
                SecurityEvent
            )
        ) == 0

        assert db.scalar(
            select(func.count()).select_from(
                SuricataImportedAlert
            )
        ) == 0

    response = client.get(
        "/api/security/events/summary"
    )

    assert response.json()["total_events"] == 0


def test_system_operating_mode(integration):

    client, _ = integration

    response = client.get(
        "/api/system/info"
    )

    assert response.status_code == 200

    data = response.json()

    assert data["response_mode"] == "dry_run"

    assert data["modules"][
        "intrusion_detection"
    ] == "suricata_offline_ingestion_ready"
