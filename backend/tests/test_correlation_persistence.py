from copy import deepcopy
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
    correlation,
)

from app.models.security_event import SecurityEvent

from app.models.correlation import (
    CorrelationRecord,
    CorrelationEventLink,
    IncidentRecommendationRecord,
)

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
    source_ip="192.168.50.20",
    severity="high",
    risk_score=None,
):

    event = SecurityEvent(
        title="Synthetic correlation persistence test",
        event_type="port_scan",
        severity=severity,
        source_ip=source_ip,
        destination_ip="192.168.50.10",
        source="manual_test",
        status="new",
        risk_score=risk_score,
        detected_at=(
            START + timedelta(seconds=offset)
        ),
    )

    db.add(event)

    db.flush()

    return event


def seed_group(
    db,
    source_ip="192.168.50.20",
    severity="high",
):

    first = add_event(
        db,
        10,
        source_ip=source_ip,
        severity=severity,
    )

    second = add_event(
        db,
        30,
        source_ip=source_ip,
        severity=severity,
    )

    db.commit()

    return first.id, second.id


def analyze(db):

    return correlate_security_events(
        db,
        start_at=START,
        end_at=END,
        source="manual_test",
    )


def count_rows(db, model):

    return db.scalar(
        select(func.count()).select_from(model)
    )


def test_persist_group_and_recommendation(db):

    event_ids = seed_group(db)

    result = persist_correlation_results(
        db,
        analyze(db),
    )

    assert result["imported_count"] == 1

    assert result["recommendations_saved"] == 1

    snapshot_id = result[
        "imported_snapshot_ids"
    ][0]

    record = db.get(
        CorrelationRecord,
        snapshot_id,
    )

    assert record.risk_score == 68

    assert record.event_count == 2

    assert record.details["event_ids"] == list(
        event_ids
    )

    assert count_rows(
        db,
        CorrelationEventLink,
    ) == 2

    recommendation = db.get(
        IncidentRecommendationRecord,
        snapshot_id,
    )

    assert recommendation.is_test_data is True

    assert recommendation.review_status == "pending_review"

    assert recommendation.recommendation_type == "lab_review"


def test_repeated_snapshot_is_idempotent(db):

    seed_group(db)

    analysis = analyze(db)

    first = persist_correlation_results(
        db,
        analysis,
    )

    second = persist_correlation_results(
        db,
        analysis,
    )

    assert first["imported_count"] == 1

    assert second["imported_count"] == 0

    assert second["duplicate_count"] == 1

    assert count_rows(
        db,
        CorrelationRecord,
    ) == 1

    assert count_rows(
        db,
        IncidentRecommendationRecord,
    ) == 1


def test_expanded_group_creates_new_snapshot(db):

    seed_group(db)

    first = persist_correlation_results(
        db,
        analyze(db),
    )

    add_event(db, 50)

    db.commit()

    second = persist_correlation_results(
        db,
        analyze(db),
    )

    first_id = first["imported_snapshot_ids"][0]

    second_id = second["imported_snapshot_ids"][0]

    assert first_id != second_id

    old = db.get(
        CorrelationRecord,
        first_id,
    )

    new = db.get(
        CorrelationRecord,
        second_id,
    )

    assert old.fingerprint == new.fingerprint

    assert old.event_count == 2

    assert new.event_count == 3

    assert old.risk_score == 68

    assert new.risk_score == 71

    assert count_rows(
        db,
        CorrelationEventLink,
    ) == 5


def test_medium_risk_without_recommendation(db):

    seed_group(
        db,
        severity="medium",
    )

    result = persist_correlation_results(
        db,
        analyze(db),
    )

    assert result["imported_count"] == 1

    assert result["recommendations_saved"] == 0

    assert count_rows(
        db,
        IncidentRecommendationRecord,
    ) == 0


def test_missing_event_rolls_back_batch(db):

    seed_group(
        db,
        source_ip="192.168.50.20",
    )

    seed_group(
        db,
        source_ip="192.168.50.30",
    )

    analysis = deepcopy(
        analyze(db)
    )

    analysis["groups"][1]["event_ids"][1] = 999999

    with pytest.raises(ValueError):

        persist_correlation_results(
            db,
            analysis,
        )

    assert count_rows(
        db,
        CorrelationRecord,
    ) == 0

    assert count_rows(
        db,
        CorrelationEventLink,
    ) == 0

    assert count_rows(
        db,
        IncidentRecommendationRecord,
    ) == 0


def test_empty_analysis(db):

    result = persist_correlation_results(
        db,
        analyze(db),
    )

    assert result["input_groups"] == 0

    assert result["imported_count"] == 0

    assert result["recommendations_saved"] == 0


def test_no_automatic_incident_or_response(db):

    first = add_event(
        db,
        10,
        risk_score=25,
    )

    second = add_event(
        db,
        30,
    )

    db.commit()

    result = persist_correlation_results(
        db,
        analyze(db),
    )

    assert result["incidents_created"] == 0

    assert result["automatic_response_allowed"] is False

    for name in (
        "incidents",
        "response_actions",
        "firewall_policies",
    ):

        assert db.scalar(
            select(func.count()).select_from(
                Base.metadata.tables[name]
            )
        ) == 0

    db.expire_all()

    assert first.risk_score == 25

    assert second.risk_score is None

    assert first.status == "new"


def test_save_multiple_groups(db):

    seed_group(
        db,
        source_ip="192.168.50.20",
    )

    seed_group(
        db,
        source_ip="192.168.50.30",
    )

    result = persist_correlation_results(
        db,
        analyze(db),
    )

    assert result["imported_count"] == 2

    assert result["recommendations_saved"] == 2

    assert count_rows(
        db,
        CorrelationEventLink,
    ) == 4


def test_conflicting_group_fingerprint(db):

    seed_group(db)

    original = analyze(db)

    add_event(db, 50)

    db.commit()

    expanded = analyze(db)

    combined = {
        **original,
        "groups": [
            original["groups"][0],
            expanded["groups"][0],
        ],
    }

    with pytest.raises(ValueError):

        persist_correlation_results(
            db,
            combined,
        )

    assert count_rows(
        db,
        CorrelationRecord,
    ) == 0


def test_invalid_observation_window(db):

    seed_group(db)

    analysis = deepcopy(
        analyze(db)
    )

    group = analysis["groups"][0]

    group["last_seen"] = group["window_end"]

    with pytest.raises(ValueError):

        persist_correlation_results(
            db,
            analysis,
        )

    assert count_rows(
        db,
        CorrelationRecord,
    ) == 0
