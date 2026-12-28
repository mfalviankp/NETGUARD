from datetime import datetime, timezone

import pytest

from sqlalchemy import (
    create_engine,
    event,
    func,
    select,
)

from sqlalchemy.orm import Session

from app.database.base import Base

from app.models import (
    asset,
    foundation,
    traffic_flow,
    traffic_capture_import,
    suricata_import,
    behavioral_anomaly,
)

from app.models.security_event import SecurityEvent

from app.models.incident import (
    Incident,
)

from app.models.correlation import (
    CorrelationRecord,
    CorrelationEventLink,
    IncidentRecommendationRecord,
)

from app.models.incident_correlation import (
    IncidentCorrelationLink,
)

from app.incidents.correlation_incident import (
    IncidentCreationError,
    create_incident_from_recommendation,
)


SNAPSHOT_ID = "a" * 64

NEW_SNAPSHOT_ID = "b" * 64

FINGERPRINT = "f" * 64

RECOMMENDATION_ID = "c" * 64


@pytest.fixture
def db():

    engine = create_engine("sqlite://")

    @event.listens_for(engine, "connect")
    def enable_foreign_keys(connection, _record):

        connection.execute(
            "PRAGMA foreign_keys=ON"
        )

    Base.metadata.create_all(bind=engine)

    try:

        with Session(
            engine,
            autoflush=False,
        ) as session:

            yield session

    finally:

        engine.dispose()


def seed_snapshot(
    db,
    *,
    snapshot_id=SNAPSHOT_ID,
    event_ids=None,
    minute=30,
    source="manual_test",
    is_test_data=True,
    with_recommendation=True,
):

    if event_ids is None:

        events = [
            SecurityEvent(
                title="Synthetic event A",
                event_type="port_scan",
                severity="high",
                source_ip="192.168.50.20",
                destination_ip="192.168.50.10",
                protocol="TCP",
                source=source,
                status="new",
                risk_score=None,
                detected_at=datetime(
                    2026, 12, 12, 5, 23,
                    tzinfo=timezone.utc,
                ),
            ),
            SecurityEvent(
                title="Synthetic event B",
                event_type="authentication_failure",
                severity="medium",
                source_ip="192.168.50.20",
                destination_ip="192.168.50.10",
                protocol="TCP",
                source=source,
                status="new",
                risk_score=None,
                detected_at=datetime(
                    2026, 12, 12, 5, 24,
                    tzinfo=timezone.utc,
                ),
            ),
        ]

        db.add_all(events)

        db.flush()

        event_ids = [
            item.id
            for item in events
        ]

    scope = (
        "lab_or_synthetic"
        if is_test_data
        else "offline_alert_review"
    )

    group = CorrelationRecord(
        snapshot_id=snapshot_id,
        fingerprint=FINGERPRINT,
        source=source,
        dataset_key=source,
        assessment_scope=scope,
        source_ip="192.168.50.20",
        window_start=datetime(
            2026, 12, 12, 5, 20,
            tzinfo=timezone.utc,
        ),
        window_end=datetime(
            2026, 12, 12, 5, 25,
            tzinfo=timezone.utc,
        ),
        event_count=len(event_ids),
        risk_score=68,
        risk_level="high",
        details={
            "event_ids": event_ids,
            "highest_severity": "high",
        },
        created_at=datetime(
            2026, 12, 12, 5, minute,
            tzinfo=timezone.utc,
        ),
    )

    db.add(group)

    db.flush()

    for event_id in event_ids:

        db.add(
            CorrelationEventLink(
                correlation_snapshot_id=snapshot_id,
                security_event_id=event_id,
            )
        )

    if with_recommendation:

        db.add(
            IncidentRecommendationRecord(
                correlation_snapshot_id=snapshot_id,
                recommendation_id=RECOMMENDATION_ID,
                recommendation_type=(
                    "lab_review"
                    if is_test_data
                    else "incident_review"
                ),
                review_status="pending_review",
                risk_score=68,
                risk_level="high",
                is_test_data=is_test_data,
                details={
                    "title": "Correlation review: 192.168.50.20",
                    "description": "Review correlated records.",
                    "event_ids": event_ids,
                },
            )
        )

    db.commit()

    return event_ids


def count_incidents(db):

    return db.scalar(
        select(func.count())
        .select_from(Incident)
    )


def count_links(db):

    return db.scalar(
        select(func.count())
        .select_from(IncidentCorrelationLink)
    )


def test_create_lab_incident(db):

    event_ids = seed_snapshot(db)

    result = create_incident_from_recommendation(
        db,
        snapshot_id=SNAPSHOT_ID,
    )

    assert result.created is True

    assert result.incident.title.startswith("[LAB]")
    assert result.incident.status == "open"
    assert result.incident.severity == "high"
    assert result.incident.risk_score == 68

    assert result.incident.source_ip == "192.168.50.20"

    assert result.incident.destination_ip == "192.168.50.10"

    assert sorted(
        result.incident.event_ids
    ) == sorted(event_ids)

    assert result.link.is_test_data is True

    assert (
        result.link.correlation_snapshot_id
        == SNAPSHOT_ID
    )

    db.commit()

    assert count_incidents(db) == 1
    assert count_links(db) == 1

    for event_id in event_ids:

        source_event = db.get(
            SecurityEvent,
            event_id,
        )

        assert source_event.status == "new"
        assert source_event.risk_score is None


def test_duplicate_incident_prevention(db):

    seed_snapshot(db)

    first = create_incident_from_recommendation(
        db,
        snapshot_id=SNAPSHOT_ID,
    )

    db.commit()

    second = create_incident_from_recommendation(
        db,
        snapshot_id=SNAPSHOT_ID,
    )

    assert first.created is True
    assert second.created is False

    assert first.incident.id == second.incident.id

    assert count_incidents(db) == 1
    assert count_links(db) == 1


def test_missing_snapshot(db):

    with pytest.raises(
        IncidentCreationError
    ) as exc:

        create_incident_from_recommendation(
            db,
            snapshot_id=SNAPSHOT_ID,
        )

    assert exc.value.code == "not_found"

    assert count_incidents(db) == 0


def test_missing_recommendation(db):

    seed_snapshot(
        db,
        with_recommendation=False,
    )

    with pytest.raises(
        IncidentCreationError
    ) as exc:

        create_incident_from_recommendation(
            db,
            snapshot_id=SNAPSHOT_ID,
        )

    assert exc.value.code == "not_found"

    assert count_incidents(db) == 0


def test_reject_stale_snapshot(db):

    event_ids = seed_snapshot(db)

    seed_snapshot(
        db,
        snapshot_id=NEW_SNAPSHOT_ID,
        event_ids=event_ids,
        minute=31,
    )

    with pytest.raises(
        IncidentCreationError
    ) as exc:

        create_incident_from_recommendation(
            db,
            snapshot_id=SNAPSHOT_ID,
        )

    assert exc.value.code == "stale_snapshot"

    assert count_incidents(db) == 0


def test_new_snapshot_preserves_existing_incident(db):

    event_ids = seed_snapshot(db)

    first = create_incident_from_recommendation(
        db,
        snapshot_id=SNAPSHOT_ID,
    )

    db.commit()

    seed_snapshot(
        db,
        snapshot_id=NEW_SNAPSHOT_ID,
        event_ids=event_ids,
        minute=31,
    )

    second = create_incident_from_recommendation(
        db,
        snapshot_id=NEW_SNAPSHOT_ID,
    )

    assert second.created is False

    assert first.incident.id == second.incident.id

    assert (
        second.link.correlation_snapshot_id
        == SNAPSHOT_ID
    )

    assert count_incidents(db) == 1


def test_create_offline_review_incident(db):

    seed_snapshot(
        db,
        source="suricata_eve_offline",
        is_test_data=False,
    )

    result = create_incident_from_recommendation(
        db,
        snapshot_id=SNAPSHOT_ID,
    )

    assert result.created is True

    assert result.incident.title.startswith(
        "[REVIEW]"
    )

    assert result.link.is_test_data is False

    assert (
        result.link.assessment_scope
        == "offline_alert_review"
    )


def test_reject_inconsistent_evidence(db):

    seed_snapshot(db)

    group = db.get(
        CorrelationRecord,
        SNAPSHOT_ID,
    )

    group.event_count = 3

    db.commit()

    with pytest.raises(
        IncidentCreationError
    ) as exc:

        create_incident_from_recommendation(
            db,
            snapshot_id=SNAPSHOT_ID,
        )

    assert exc.value.code == "invalid_evidence"

    assert count_incidents(db) == 0


def test_reject_inconsistent_scope(db):

    seed_snapshot(db)

    recommendation = db.get(
        IncidentRecommendationRecord,
        SNAPSHOT_ID,
    )

    recommendation.is_test_data = False

    db.commit()

    with pytest.raises(
        IncidentCreationError
    ) as exc:

        create_incident_from_recommendation(
            db,
            snapshot_id=SNAPSHOT_ID,
        )

    assert exc.value.code == "invalid_scope"

    assert count_incidents(db) == 0


def test_transaction_rollback(db):

    seed_snapshot(db)

    result = create_incident_from_recommendation(
        db,
        snapshot_id=SNAPSHOT_ID,
    )

    assert result.created is True

    assert count_incidents(db) == 1

    db.rollback()

    assert count_incidents(db) == 0
    assert count_links(db) == 0
