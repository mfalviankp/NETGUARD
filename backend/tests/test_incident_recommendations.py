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
)

from app.models.security_event import SecurityEvent

from app.correlation.event_correlation import (
    CorrelationEvent,
    correlate_events,
)

from app.correlation.database_correlation import (
    serialize_group,
)

from app.correlation.incident_recommendations import (
    generate_incident_recommendations,
    recommend_incidents_from_database,
)


START = datetime(
    2025, 10, 10, 8, 0,
    tzinfo=timezone.utc,
)


def make_group(
    severity="high",
    source="manual_test",
    event_count=2,
    reverse=False,
):

    events = [
        CorrelationEvent(
            event_id=index,
            source=source,
            event_type="port_scan",
            severity=severity,
            source_ip="192.168.50.20",
            destination_ip="192.168.50.10",
            detected_at=(
                START + timedelta(seconds=index)
            ),
        )
        for index in range(1, event_count + 1)
    ]

    if reverse:

        events.reverse()

    result = correlate_events(events)

    return serialize_group(
        result["groups"][0]
    )


def test_lab_high_risk_recommendation():

    result = generate_incident_recommendations([
        make_group(),
    ])

    assert result["recommended_count"] == 1

    assert result["lab_recommendations"] == 1

    recommendation = result["recommendations"][0]

    assert recommendation["risk_score"] == 68

    assert recommendation["recommendation_type"] == "lab_review"

    assert recommendation["is_test_data"] is True

    assert recommendation["incident_created"] is False

    assert recommendation["automatic_response_allowed"] is False


def test_offline_critical_recommendation():

    result = generate_incident_recommendations([
        make_group(
            severity="critical",
            source="suricata_eve_offline",
        ),
    ])

    assert result["analyst_review_recommendations"] == 1

    recommendation = result["recommendations"][0]

    assert recommendation["risk_level"] == "critical"

    assert recommendation["recommendation_type"] == "incident_review"

    assert recommendation["review_status"] == "pending_review"

    assert recommendation["incident_created"] is False


def test_below_threshold():

    result = generate_incident_recommendations([
        make_group(severity="medium"),
    ])

    assert result["recommended_count"] == 0

    assert result["skipped_below_threshold"] == 1


def test_duplicate_group():

    group = make_group()

    result = generate_incident_recommendations([
        group,
        group,
    ])

    assert result["input_groups"] == 2

    assert result["duplicate_groups"] == 1

    assert result["recommended_count"] == 1


def test_conflicting_group():

    with pytest.raises(ValueError):

        generate_incident_recommendations([
            make_group(event_count=2),
            make_group(event_count=3),
        ])


def test_deterministic_recommendation_id():

    first = generate_incident_recommendations([
        make_group(),
    ])

    second = generate_incident_recommendations([
        make_group(reverse=True),
    ])

    updated = generate_incident_recommendations([
        make_group(event_count=3),
    ])

    first_id = first["recommendations"][0][
        "recommendation_id"
    ]

    assert first_id == second["recommendations"][0][
        "recommendation_id"
    ]

    assert first_id != updated["recommendations"][0][
        "recommendation_id"
    ]


def test_invalid_event_count():

    group = make_group()

    invalid = deepcopy(group)

    invalid["event_count"] = 999

    with pytest.raises(ValueError):

        generate_incident_recommendations([
            invalid,
        ])


def test_inconsistent_provenance():

    group = make_group()

    group["risk"]["is_test_data"] = False

    with pytest.raises(ValueError):

        generate_incident_recommendations([
            group,
        ])


def test_reject_automatic_response():

    group = make_group()

    group["risk"]["automatic_response_allowed"] = True

    with pytest.raises(ValueError):

        generate_incident_recommendations([
            group,
        ])


def test_invalid_risk_level():

    group = make_group()

    group["risk"]["risk_level"] = "critical"

    with pytest.raises(ValueError):

        generate_incident_recommendations([
            group,
        ])


def test_empty_groups():

    result = generate_incident_recommendations([])

    assert result["recommended_count"] == 0

    assert result["recommendations"] == []

    assert result["incidents_created"] == 0


def test_database_integration():

    engine = create_engine(
        "sqlite:///:memory:"
    )

    Base.metadata.create_all(bind=engine)

    try:

        with Session(engine) as db:

            for offset in (10, 30):

                db.add(
                    SecurityEvent(
                        title="Synthetic event",
                        event_type="port_scan",
                        severity="high",
                        source_ip="192.168.50.20",
                        destination_ip="192.168.50.10",
                        source="manual_test",
                        status="new",
                        detected_at=(
                            START
                            + timedelta(seconds=offset)
                        ),
                    )
                )

            db.commit()

            result = recommend_incidents_from_database(
                db,
                start_at=START,
                end_at=(
                    START + timedelta(minutes=5)
                ),
            )

            assert result["mode"] == "preview"

            assert result["correlation_group_count"] == 1

            assert result["recommended_count"] == 1

            for name in (
                "incidents",
                "response_actions",
                "firewall_policies",
            ):

                count = db.scalar(
                    select(func.count()).select_from(
                        Base.metadata.tables[name]
                    )
                )

                assert count == 0

            records = db.scalars(
                select(SecurityEvent)
            ).all()

            assert len(records) == 2

            assert all(
                record.risk_score is None
                for record in records
            )

    finally:

        engine.dispose()
