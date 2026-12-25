import json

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

from app.models.security_event import SecurityEvent
from app.models.behavioral_anomaly import BehavioralAnomaly

from app.correlation import database_correlation

from app.correlation.database_correlation import (
    correlate_security_events,
    CorrelationQueryLimitError,
)


START = datetime(
    2025, 10, 10, 8, 0,
    tzinfo=timezone.utc,
)

END = START + timedelta(minutes=10)


@pytest.fixture
def db():

    engine = create_engine(
        "sqlite:///:memory:"
    )

    Base.metadata.create_all(bind=engine)

    try:

        with Session(engine) as session:

            yield session

    finally:

        engine.dispose()


def add_event(
    db,
    offset=0,
    *,
    source="manual_test",
    source_ip="192.168.50.20",
    event_type="port_scan",
    severity="high",
    risk_score=None,
):

    record = SecurityEvent(
        title="Synthetic correlation test",
        description="Offline database correlation test.",
        event_type=event_type,
        severity=severity,
        source_ip=source_ip,
        destination_ip="192.168.50.10",
        protocol="TCP",
        source=source,
        status="new",
        risk_score=risk_score,
        detected_at=(
            START + timedelta(seconds=offset)
        ),
    )

    db.add(record)

    db.flush()

    return record


def analyze(db, **changes):

    parameters = {
        "start_at": START,
        "end_at": END,
    }

    parameters.update(changes)

    return correlate_security_events(
        db,
        **parameters,
    )


def test_correlates_saved_security_events(db):

    first = add_event(db, 10)

    second = add_event(
        db,
        60,
        event_type="authentication_failure",
        severity="medium",
    )

    add_event(
        db,
        80,
        source_ip="192.168.50.30",
    )

    db.commit()

    result = analyze(db)

    assert result["input_events"] == 3

    assert result["group_count"] == 1

    assert result["correlated_events"] == 2

    assert result["uncorrelated_events"] == 1

    group = result["groups"][0]

    assert group["event_ids"] == [
        first.id,
        second.id,
    ]

    assert group["risk"]["risk_score"] == 68

    assert group["dataset_key"] == "manual_test"

    json.dumps(result)


def test_database_is_read_only(db):

    first = add_event(
        db,
        risk_score=42,
    )

    second = add_event(
        db,
        30,
    )

    db.commit()

    tables = [
        "security_events",
        "incidents",
        "response_actions",
        "firewall_policies",
        "audit_logs",
    ]

    def counts():

        return {
            name: db.scalar(
                select(func.count()).select_from(
                    Base.metadata.tables[name]
                )
            )
            for name in tables
        }

    before = counts()

    result = analyze(db)

    assert result["mode"] == "preview"

    assert result["group_count"] == 1

    assert before == counts()

    db.expire_all()

    assert first.risk_score == 42

    assert second.risk_score is None


def test_source_filter(db):

    add_event(db, 10)

    add_event(db, 20)

    add_event(
        db,
        30,
        source="suricata_eve_offline",
    )

    add_event(
        db,
        40,
        source="suricata_eve_offline",
    )

    db.commit()

    all_sources = analyze(db)

    manual_only = analyze(
        db,
        source="manual_test",
    )

    assert all_sources["group_count"] == 2

    assert manual_only["group_count"] == 1

    assert manual_only["input_events"] == 2


def test_behavioral_dataset_metadata(db):

    for index, dataset in enumerate([
        "manual_test",
        "manual_test",
        "synthetic_pcap",
    ]):

        event = add_event(
            db,
            index * 10,
            source="behavioral_anomaly_offline",
            event_type="behavioral_anomaly",
            severity="low",
        )

        db.add(
            BehavioralAnomaly(
                fingerprint=f"{event.id:064x}",
                security_event_id=event.id,
                traffic_source=dataset,
                window_start=START,
                window_end=(
                    START + timedelta(minutes=1)
                ),
                baseline_sample_count=10,
                findings=[],
            )
        )

    add_event(
        db,
        40,
        source="behavioral_anomaly_offline",
        event_type="behavioral_anomaly",
        severity="low",
    )

    db.commit()

    result = analyze(db)

    assert result["input_events"] == 4

    assert result["group_count"] == 1

    group = result["groups"][0]

    assert group["dataset_key"] == "manual_test"

    assert group["event_count"] == 2

    assert result["skipped_counts"][
        "missing_behavioral_dataset"
    ] == 1


def test_missing_source_ip(db):

    add_event(
        db,
        source_ip=None,
    )

    db.commit()

    result = analyze(db)

    assert result["group_count"] == 0

    assert result["skipped_counts"][
        "missing_source_ip"
    ] == 1


def test_half_open_analysis_range(db):

    add_event(db, -1)

    add_event(db, 0)

    add_event(db, 299)

    add_event(db, 600)

    db.commit()

    result = analyze(db)

    assert result["input_events"] == 2

    assert result["group_count"] == 1

    assert result["correlated_events"] == 2


def test_empty_database(db):

    result = analyze(db)

    assert result["input_events"] == 0

    assert result["group_count"] == 0

    assert result["groups"] == []


def test_invalid_analysis_range(db):

    invalid = [
        {
            "start_at": START.replace(
                tzinfo=None
            ),
        },
        {
            "end_at": START,
        },
        {
            "start_at": (
                START + timedelta(seconds=15)
            ),
        },
        {
            "window_seconds": 0,
        },
        {
            "min_events": 1,
        },
    ]

    for changes in invalid:

        with pytest.raises(ValueError):

            analyze(
                db,
                **changes,
            )


def test_unsupported_source_filter(db):

    with pytest.raises(ValueError):

        analyze(
            db,
            source="live_wifi",
        )


def test_query_limit(db, monkeypatch):

    add_event(db, 10)

    add_event(db, 20)

    db.commit()

    monkeypatch.setattr(
        database_correlation,
        "MAX_CORRELATION_EVENTS",
        1,
    )

    with pytest.raises(CorrelationQueryLimitError):

        analyze(db)


def test_utc_range_normalization(db):

    add_event(db, 10)

    add_event(db, 20)

    db.commit()

    local_timezone = timezone(
        timedelta(hours=7)
    )

    result = analyze(
        db,
        start_at=START.astimezone(
            local_timezone
        ),
        end_at=END.astimezone(
            local_timezone
        ),
    )

    assert result["group_count"] == 1

    assert (
        result["analysis_range"]["start_at"]
        == START.isoformat()
    )
