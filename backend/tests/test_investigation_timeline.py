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
    correlation,
    incident_correlation,
    incident_lifecycle,
)

from app.models.incident import Incident

from app.models.security_event import SecurityEvent

from app.models.correlation import (
    CorrelationRecord,
    IncidentRecommendationRecord,
    CorrelationEventLink,
)

from app.models.incident_correlation import (
    IncidentCorrelationLink,
)

from app.models.incident_lifecycle import (
    IncidentStatusHistory,
)

from app.models.foundation import (
    AuditLog,
    ResponseAction,
)

from app.incidents.investigation_timeline import (
    IncidentTimelineError,
    build_incident_timeline,
)


SNAPSHOT_ID = "a" * 64

FINGERPRINT = "b" * 64

RECOMMENDATION_ID = "c" * 64


def timestamp(minute):

    return datetime(
        2026, 10, 10,
        8, minute,
        tzinfo=timezone.utc,
    )


def make_event(title, minute):

    return SecurityEvent(
        title=title,
        description="Synthetic timeline event.",
        event_type="lab_validation",
        severity="high",
        source_ip="192.168.50.20",
        destination_ip="192.168.50.10",
        protocol="TCP",
        source="manual_test",
        status="new",
        detected_at=timestamp(minute),
        created_at=timestamp(10),
    )


@pytest.fixture
def environment():

    engine = create_engine("sqlite://")

    @event.listens_for(engine, "connect")
    def enable_foreign_keys(connection, _record):

        connection.execute(
            "PRAGMA foreign_keys=ON"
        )

    Base.metadata.create_all(bind=engine)

    try:

        with Session(engine) as db:

            first = make_event(
                "LAB Evidence A",
                1,
            )

            second = make_event(
                "LAB Evidence B",
                2,
            )

            unrelated = make_event(
                "Unrelated LAB evidence",
                3,
            )

            db.add_all([
                first,
                second,
                unrelated,
            ])

            db.flush()

            incident = Incident(
                title="[LAB] Timeline validation",
                severity="high",
                risk_score=68,
                status="investigating",
                events=[first, second],
                created_at=timestamp(15),
                updated_at=timestamp(20),
            )

            another_incident = Incident(
                title="[LAB] Unrelated incident",
                severity="medium",
                risk_score=40,
                status="open",
                events=[unrelated],
                created_at=timestamp(16),
            )

            db.add_all([
                incident,
                another_incident,
            ])

            db.flush()

            db.add_all([

                IncidentStatusHistory(
                    incident_id=incident.id,
                    from_status="open",
                    to_status="investigating",
                    transition_type="triage",
                    reason="Laboratory review started.",
                    actor="local",
                    created_at=timestamp(20),
                ),

                ResponseAction(
                    incident_id=incident.id,
                    action="block_ip",
                    target_ip="192.168.50.20",
                    reason="Synthetic dry-run validation.",
                    mode="dry_run",
                    status="simulated",
                    created_at=timestamp(25),
                ),

                IncidentStatusHistory(
                    incident_id=another_incident.id,
                    from_status="investigating",
                    to_status="open",
                    transition_type="return_to_open",
                    actor="local",
                    created_at=timestamp(21),
                ),

            ])

            db.commit()

            yield db, incident.id

    finally:

        engine.dispose()


def timeline(environment, **options):

    db, incident_id = environment

    return build_incident_timeline(
        db,
        incident_id=incident_id,
        **options,
    )


def attach_correlation(db, incident_id):

    incident = db.get(
        Incident,
        incident_id,
    )

    record = CorrelationRecord(
        snapshot_id=SNAPSHOT_ID,
        fingerprint=FINGERPRINT,
        source="manual_test",
        dataset_key="manual_test",
        assessment_scope="lab_or_synthetic",
        source_ip="192.168.50.20",
        window_start=timestamp(0),
        window_end=timestamp(5),
        event_count=2,
        risk_score=68,
        risk_level="high",
        details={
            "event_ids": incident.event_ids,
            "event_types": [
                "lab_validation",
            ],
        },
        created_at=timestamp(11),
    )

    db.add(record)

    db.flush()

    db.add_all([

        CorrelationEventLink(
            correlation_snapshot_id=SNAPSHOT_ID,
            security_event_id=event_id,
        )

        for event_id in incident.event_ids

    ])

    recommendation = (
        IncidentRecommendationRecord(
            correlation_snapshot_id=SNAPSHOT_ID,
            recommendation_id=RECOMMENDATION_ID,
            recommendation_type="lab_review",
            review_status="pending_review",
            risk_score=68,
            risk_level="high",
            is_test_data=True,
            details={
                "description": "Investigate laboratory records.",
            },
            created_at=timestamp(12),
        )
    )

    db.add(recommendation)

    db.flush()

    db.add(
        IncidentCorrelationLink(
            incident_id=incident_id,
            correlation_snapshot_id=SNAPSHOT_ID,
            correlation_fingerprint=FINGERPRINT,
            recommendation_id=RECOMMENDATION_ID,
            recommendation_type="lab_review",
            assessment_scope="lab_or_synthetic",
            is_test_data=True,
            created_at=timestamp(15),
        )
    )

    db.commit()


def test_manual_incident_chronology(environment):

    result = timeline(environment)

    assert result["total"] == 5

    assert [
        item["kind"]
        for item in result["items"]
    ] == [
        "security_event",
        "security_event",
        "incident_created",
        "status_transition",
        "response_action",
    ]


def test_detection_and_ingestion_timestamps(environment):

    item = timeline(
        environment,
        kind="security_event",
    )["items"][0]

    assert item["occurred_at"] == (
        "2026-10-10T08:01:00+00:00"
    )

    assert item["recorded_at"] == (
        "2026-10-10T08:10:00+00:00"
    )


def test_correlation_provenance(environment):

    db, incident_id = environment

    attach_correlation(
        db,
        incident_id,
    )

    result = timeline(environment)

    assert result["total"] == 7

    assert [
        item["kind"]
        for item in result["items"]
    ] == [
        "security_event",
        "security_event",
        "correlation_snapshot",
        "incident_recommendation",
        "incident_created",
        "status_transition",
        "response_action",
    ]

    group = result["items"][2]

    assert group["details"]["snapshot_id"] == SNAPSHOT_ID

    assert group["details"]["risk_score"] == 68

    assert group["details"]["is_test_data"] is True

    created = result["items"][4]

    assert created["details"]["origin"] == (
        "correlation_recommendation"
    )


def test_response_action_is_simulated(environment):

    result = timeline(
        environment,
        kind="response_action",
    )

    assert result["total"] == 1

    item = result["items"][0]

    assert item["details"]["mode"] == "dry_run"

    assert item["details"]["status"] == "simulated"

    assert item["details"][
        "executed_on_firewall"
    ] is False


def test_incident_evidence_isolation(environment):

    result = timeline(
        environment,
        kind="security_event",
    )

    assert result["total"] == 2

    assert {
        item["title"]
        for item in result["items"]
    } == {
        "LAB Evidence A",
        "LAB Evidence B",
    }

    history = timeline(
        environment,
        kind="status_transition",
    )

    assert history["total"] == 1

    assert history["items"][0]["details"][
        "to_status"
    ] == "investigating"


def test_deterministic_timestamp_ties(environment):

    db, incident_id = environment

    incident = db.get(
        Incident,
        incident_id,
    )

    for record in incident.events:

        record.detected_at = timestamp(1)

    db.commit()

    ascending = timeline(
        environment,
        kind="security_event",
        order="asc",
    )

    descending = timeline(
        environment,
        kind="security_event",
        order="desc",
    )

    asc_ids = [
        item["details"]["event_id"]
        for item in ascending["items"]
    ]

    desc_ids = [
        item["details"]["event_id"]
        for item in descending["items"]
    ]

    assert asc_ids == sorted(asc_ids)

    assert desc_ids == list(
        reversed(asc_ids)
    )


def test_timeline_pagination(environment):

    first = timeline(
        environment,
        order="desc",
        limit=2,
        offset=0,
    )

    second = timeline(
        environment,
        order="desc",
        limit=2,
        offset=2,
    )

    assert first["total"] == 5

    assert second["total"] == 5

    assert len(first["items"]) == 2

    assert len(second["items"]) == 2

    assert first["items"][0]["kind"] == (
        "response_action"
    )

    assert {
        item["entry_id"]
        for item in first["items"]
    }.isdisjoint({
        item["entry_id"]
        for item in second["items"]
    })


def test_filter_by_kind(environment):

    result = timeline(
        environment,
        kind="status_transition",
    )

    assert result["total"] == 1

    item = result["items"][0]

    assert item["details"]["from_status"] == "open"

    assert item["details"]["to_status"] == "investigating"

    assert item["description"] == (
        "Laboratory review started."
    )

    empty = timeline(
        environment,
        kind="correlation_snapshot",
    )

    assert empty["total"] == 0

    assert empty["items"] == []


def test_invalid_parameters_and_missing_incident(
    environment,
):

    db, _incident_id = environment

    for options, expected_code in [

        (
            {"order": "invalid"},
            "invalid_order",
        ),

        (
            {"offset": -1},
            "invalid_pagination",
        ),

        (
            {"limit": 201},
            "invalid_pagination",
        ),

        (
            {"kind": "invalid"},
            "invalid_kind",
        ),

    ]:

        with pytest.raises(
            IncidentTimelineError
        ) as exc:

            timeline(
                environment,
                **options,
            )

        assert exc.value.code == expected_code

    with pytest.raises(
        IncidentTimelineError
    ) as exc:

        build_incident_timeline(
            db,
            incident_id=99999,
        )

    assert exc.value.code == "not_found"


def test_timeline_is_read_only(environment):

    db, incident_id = environment

    before_audit = db.scalar(
        select(func.count())
        .select_from(AuditLog)
    )

    incident = db.get(
        Incident,
        incident_id,
    )

    before_status = incident.status

    before_updated = incident.updated_at

    timeline(environment)

    timeline(
        environment,
        order="desc",
        limit=2,
    )

    after_audit = db.scalar(
        select(func.count())
        .select_from(AuditLog)
    )

    assert before_audit == after_audit

    assert incident.status == before_status

    assert incident.updated_at == before_updated

    assert not db.new

    assert not db.dirty

    assert not db.deleted
