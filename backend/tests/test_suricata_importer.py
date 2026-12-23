import json

from datetime import datetime, timezone

import pytest

from sqlalchemy import create_engine, func, select

from sqlalchemy.orm import Session

from app.models.security_event import SecurityEvent

from app.models.suricata_import import (
    SuricataImportedAlert
)

from app.collectors import suricata_importer

from app.collectors.suricata_importer import (
    fingerprint_alert,
    import_eve_file
)


@pytest.fixture
def db():

    from app.database.base import Base

    from app.models import (
        asset,
        security_event,
        traffic_flow,
        incident,
        foundation,
        traffic_capture_import,
        suricata_import,
    )

    engine = create_engine("sqlite://")

    Base.metadata.create_all(bind=engine)

    try:

        with Session(
            engine,
            autoflush=False
        ) as session:

            yield session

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


def count_events(db):

    return db.scalar(
        select(func.count()).select_from(
            SecurityEvent
        )
    )


def count_ledger(db):

    return db.scalar(
        select(func.count()).select_from(
            SuricataImportedAlert
        )
    )


def test_import_and_ledger(db, tmp_path):

    path = tmp_path / "eve.json"

    raw = create_alert()

    write_events(path, [raw])

    result = import_eve_file(db, path)

    assert result["imported_count"] == 1
    assert result["duplicate_count"] == 0
    assert result["imported_lab_events"] == 1

    event = db.get(
        SecurityEvent,
        result["imported_event_ids"][0]
    )

    assert event.event_type == "lab_validation"

    assert event.source == "suricata_eve_offline"

    assert event.severity == "low"

    assert event.risk_score is None

    timestamp = event.detected_at

    if timestamp.tzinfo is None:

        timestamp = timestamp.replace(
            tzinfo=timezone.utc
        )

    assert timestamp == datetime(
        2025, 10, 9, 8, 53, 20,
        tzinfo=timezone.utc
    )

    ledger = db.get(
        SuricataImportedAlert,
        fingerprint_alert(raw)
    )

    assert ledger.security_event_id == event.id

    assert count_ledger(db) == 1


def test_repeated_import(db, tmp_path):

    path = tmp_path / "eve.json"

    write_events(path, [create_alert()])

    first = import_eve_file(db, path)
    second = import_eve_file(db, path)

    assert first["imported_count"] == 1

    assert second["imported_count"] == 0
    assert second["duplicate_count"] == 1

    assert count_events(db) == 1
    assert count_ledger(db) == 1


def test_duplicate_within_file(db, tmp_path):

    path = tmp_path / "eve.json"

    raw = create_alert()

    write_events(path, [raw, raw])

    result = import_eve_file(db, path)

    assert result["imported_count"] == 1
    assert result["duplicate_count"] == 1

    assert count_events(db) == 1


def test_distinct_alerts(db, tmp_path):

    path = tmp_path / "eve.json"

    first = create_alert()
    second = create_alert()

    second["timestamp"] = "2025-10-09T15:53:21+0700"

    write_events(path, [first, second])

    result = import_eve_file(db, path)

    assert result["imported_count"] == 2

    assert count_events(db) == 2
    assert count_ledger(db) == 2


def test_mixed_records(db, tmp_path):

    path = tmp_path / "eve.json"

    invalid = create_alert()

    invalid["src_ip"] = "invalid"

    content = [
        "invalid-json",
        json.dumps({"event_type": "flow"}),
        json.dumps({"event_type": "alert"}),
        json.dumps(invalid),
        json.dumps(create_alert())
    ]

    path.write_text(
        "\n".join(content),
        encoding="utf-8"
    )

    result = import_eve_file(db, path)

    assert result["imported_count"] == 1

    assert result["rejected_count"] == 1
    assert result["malformed_lines"] == 1
    assert result["invalid_alert_events"] == 1
    assert result["non_alert_events"] == 1

    assert count_events(db) == 1


def test_existing_event_preserved(db, tmp_path):

    manual = SecurityEvent(
        title="Manual Test",
        event_type="manual_test",
        severity="info",
        source="manual_test"
    )

    db.add(manual)

    db.commit()

    original_id = manual.id

    path = tmp_path / "eve.json"

    write_events(path, [create_alert()])

    import_eve_file(db, path)

    assert count_events(db) == 2

    original = db.get(
        SecurityEvent,
        original_id
    )

    assert original.title == "Manual Test"
    assert original.source == "manual_test"


def test_rollback_on_failure(
    db,
    tmp_path,
    monkeypatch
):

    path = tmp_path / "eve.json"

    first = create_alert()
    second = create_alert()

    second["timestamp"] = "2025-10-09T15:53:21+0700"

    write_events(path, [first, second])

    original = suricata_importer._to_security_event

    calls = 0

    def fail_on_second(event):

        nonlocal calls

        calls += 1

        if calls == 2:

            raise RuntimeError(
                "Simulated import failure"
            )

        return original(event)

    monkeypatch.setattr(
        suricata_importer,
        "_to_security_event",
        fail_on_second
    )

    with pytest.raises(
        RuntimeError,
        match="Simulated import failure"
    ):

        import_eve_file(db, path)

    assert count_events(db) == 0
    assert count_ledger(db) == 0


def test_canonical_fingerprint(db, tmp_path):

    first = create_alert()

    second = dict(
        reversed(list(first.items()))
    )

    assert fingerprint_alert(first) == fingerprint_alert(second)

    first_path = tmp_path / "first.json"

    second_path = tmp_path / "second.json"

    write_events(first_path, [first])

    write_events(second_path, [second])

    import_eve_file(db, first_path)

    result = import_eve_file(
        db,
        second_path
    )

    assert result["imported_count"] == 0
    assert result["duplicate_count"] == 1
    assert count_events(db) == 1

