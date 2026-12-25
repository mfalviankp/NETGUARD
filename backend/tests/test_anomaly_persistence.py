import hashlib

from datetime import datetime, timedelta, timezone

import pytest

from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import Session

from app.database.base import Base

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

from app.models.behavioral_anomaly import BehavioralAnomaly
from app.models.security_event import SecurityEvent

from app.detection.anomaly_event_generator import (
    GeneratedAnomalyEvent,
)

from app.detection.anomaly_persistence import (
    persist_anomaly_events,
)


@pytest.fixture
def db():

    engine = create_engine("sqlite:///:memory:")

    Base.metadata.create_all(bind=engine)

    try:

        with Session(engine) as session:

            yield session

    finally:

        engine.dispose()


def make_event(window_offset=0):

    start = datetime(
        2025, 10, 9, 8, 0,
        tzinfo=timezone.utc,
    ) + timedelta(minutes=window_offset)

    end = start + timedelta(minutes=1)

    fingerprint = hashlib.sha256(
        start.isoformat().encode()
    ).hexdigest()

    return GeneratedAnomalyEvent(
        title="Behavioral anomaly on 192.168.50.20",
        description="Synthetic anomaly database test.",
        event_type="behavioral_anomaly",
        severity="low",
        source_ip="192.168.50.20",
        detected_at=end,
        traffic_source="synthetic_pcap",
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


def count_rows(db, model):

    return db.scalar(
        select(func.count()).select_from(model)
    )


def test_persist_anomaly_event(db):

    event = make_event()

    result = persist_anomaly_events(
        db,
        [event],
    )

    assert result["imported_count"] == 1

    assert result["duplicate_count"] == 0

    assert count_rows(db, SecurityEvent) == 1

    assert count_rows(db, BehavioralAnomaly) == 1

    record = db.get(
        BehavioralAnomaly,
        event.fingerprint,
    )

    assert record.baseline_sample_count == 20

    assert record.findings[0]["metric"] == "flow_count"

    security_record = db.get(
        SecurityEvent,
        record.security_event_id,
    )

    assert security_record.event_type == "behavioral_anomaly"

    assert security_record.source == "behavioral_anomaly_offline"

    assert security_record.risk_score is None


def test_repeated_import(db):

    event = make_event()

    persist_anomaly_events(db, [event])

    result = persist_anomaly_events(db, [event])

    assert result["imported_count"] == 0

    assert result["duplicate_count"] == 1

    assert count_rows(db, BehavioralAnomaly) == 1

    assert count_rows(db, SecurityEvent) == 1


def test_duplicate_within_batch(db):

    event = make_event()

    result = persist_anomaly_events(
        db,
        [event, event],
    )

    assert result["input_events"] == 2

    assert result["imported_count"] == 1

    assert result["duplicate_count"] == 1


def test_distinct_windows(db):

    result = persist_anomaly_events(
        db,
        [
            make_event(0),
            make_event(1),
        ],
    )

    assert result["imported_count"] == 2

    assert count_rows(db, BehavioralAnomaly) == 2

    assert count_rows(db, SecurityEvent) == 2


def test_manual_event_preserved(db):

    manual = SecurityEvent(
        title="Manual test event",
        event_type="manual_test",
        severity="info",
        source="manual_test",
        status="new",
    )

    db.add(manual)

    db.commit()

    manual_id = manual.id

    persist_anomaly_events(
        db,
        [make_event()],
    )

    assert count_rows(db, SecurityEvent) == 2

    assert db.get(
        SecurityEvent,
        manual_id,
    ).source == "manual_test"


def test_rollback_on_invalid_event(db):

    valid = make_event(0)

    invalid = make_event(1).model_copy(
        update={
            "event_type": "invalid_type",
        }
    )

    with pytest.raises(ValueError):

        persist_anomaly_events(
            db,
            [valid, invalid],
        )

    assert count_rows(db, SecurityEvent) == 0

    assert count_rows(db, BehavioralAnomaly) == 0


def test_empty_batch(db):

    result = persist_anomaly_events(db, [])

    assert result["input_events"] == 0

    assert result["imported_count"] == 0

    assert result["duplicate_count"] == 0

    assert result["imported_event_ids"] == []
