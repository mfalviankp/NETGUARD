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
    security_event,
    traffic_flow,
    traffic_capture_import,
    suricata_import,
    behavioral_anomaly,
    correlation,
    incident_correlation,
)

from app.models.incident import Incident

from app.models.foundation import AuditLog

from app.models.incident_lifecycle import (
    IncidentStatusHistory,
)

from app.incidents.lifecycle import (
    IncidentLifecycleError,
    get_allowed_transitions,
    transition_incident,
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

            incident = Incident(
                title="[LAB] Incident lifecycle test",
                description="Synthetic investigation record.",
                severity="high",
                status="open",
                risk_score=68,
                source_ip="192.168.50.20",
                destination_ip="192.168.50.10",
            )

            db.add(incident)

            db.commit()

            incident_id = incident.id

            yield db, incident_id

    finally:

        engine.dispose()


def history_count(db):

    return db.scalar(
        select(func.count())
        .select_from(IncidentStatusHistory)
    )


def audit_count(db):

    return db.scalar(
        select(func.count())
        .select_from(AuditLog)
        .where(
            AuditLog.action == "incident.updated"
        )
    )


def test_start_investigation(environment):

    db, incident_id = environment

    result = transition_incident(
        db,
        incident_id=incident_id,
        target_status="investigating",
        expected_status="open",
    )

    assert result.changed is True

    assert result.incident.status == "investigating"

    assert result.incident.resolved_at is None

    assert result.history.from_status == "open"

    assert result.history.to_status == "investigating"

    assert result.history.transition_type == "triage"

    assert history_count(db) == 1


def test_return_to_open(environment):

    db, incident_id = environment

    transition_incident(
        db,
        incident_id=incident_id,
        target_status="investigating",
    )

    result = transition_incident(
        db,
        incident_id=incident_id,
        target_status="open",
        reason="Return to initial triage.",
    )

    assert result.incident.status == "open"

    assert (
        result.history.transition_type
        == "return_to_open"
    )

    assert history_count(db) == 2


def test_resolve_requires_reason(environment):

    db, incident_id = environment

    with pytest.raises(
        IncidentLifecycleError
    ) as exc:

        transition_incident(
            db,
            incident_id=incident_id,
            target_status="resolved",
        )

    assert exc.value.code == "reason_required"

    assert db.get(
        Incident,
        incident_id,
    ).status == "open"

    assert history_count(db) == 0


def test_resolve_with_audit(environment):

    db, incident_id = environment

    result = transition_incident(
        db,
        incident_id=incident_id,
        target_status="resolved",
        reason="Laboratory investigation completed.",
    )

    assert result.incident.status == "resolved"

    assert result.incident.resolved_at is not None

    assert result.history.transition_type == "resolve"

    assert result.history.reason == (
        "Laboratory investigation completed."
    )

    assert history_count(db) == 1

    assert audit_count(db) == 1

    audit = db.scalar(
        select(AuditLog)
        .where(
            AuditLog.action == "incident.updated"
        )
    )

    assert audit.resource_id == incident_id

    assert audit.details["previous_status"] == "open"

    assert audit.details["status"] == "resolved"

    db.commit()


def test_false_positive(environment):

    db, incident_id = environment

    result = transition_incident(
        db,
        incident_id=incident_id,
        target_status="false_positive",
        reason="Reviewed as expected laboratory traffic.",
    )

    assert result.incident.status == "false_positive"

    assert result.incident.resolved_at is not None

    assert result.history.transition_type == "dismiss"


def test_reopen_incident(environment):

    db, incident_id = environment

    transition_incident(
        db,
        incident_id=incident_id,
        target_status="resolved",
        reason="Initial review completed.",
    )

    with pytest.raises(
        IncidentLifecycleError
    ) as exc:

        transition_incident(
            db,
            incident_id=incident_id,
            target_status="investigating",
        )

    assert exc.value.code == "reason_required"

    result = transition_incident(
        db,
        incident_id=incident_id,
        target_status="investigating",
        reason="Additional evidence requires review.",
    )

    assert result.incident.status == "investigating"

    assert result.incident.resolved_at is None

    assert result.history.transition_type == "reopen"

    assert history_count(db) == 2


def test_reject_invalid_closed_transition(environment):

    db, incident_id = environment

    transition_incident(
        db,
        incident_id=incident_id,
        target_status="resolved",
        reason="Investigation completed.",
    )

    with pytest.raises(
        IncidentLifecycleError
    ) as exc:

        transition_incident(
            db,
            incident_id=incident_id,
            target_status="false_positive",
            reason="Classification requires review.",
        )

    assert exc.value.code == "invalid_transition"

    assert history_count(db) == 1

    assert get_allowed_transitions(
        "resolved"
    ) == [
        "investigating",
        "open",
    ]


def test_idempotent_status_update(environment):

    db, incident_id = environment

    previous = db.get(
        Incident,
        incident_id,
    ).updated_at

    result = transition_incident(
        db,
        incident_id=incident_id,
        target_status="open",
    )

    assert result.changed is False

    assert result.history is None

    assert result.incident.updated_at == previous

    assert history_count(db) == 0

    assert audit_count(db) == 0


def test_reject_stale_expected_status(environment):

    db, incident_id = environment

    transition_incident(
        db,
        incident_id=incident_id,
        target_status="investigating",
    )

    with pytest.raises(
        IncidentLifecycleError
    ) as exc:

        transition_incident(
            db,
            incident_id=incident_id,
            target_status="resolved",
            expected_status="open",
            reason="Review finished.",
        )

    assert exc.value.code == "stale_status"

    assert history_count(db) == 1


def test_invalid_status_and_reason(environment):

    db, incident_id = environment

    with pytest.raises(
        IncidentLifecycleError
    ) as exc:

        transition_incident(
            db,
            incident_id=incident_id,
            target_status="invalid",
        )

    assert exc.value.code == "invalid_status"

    with pytest.raises(
        IncidentLifecycleError
    ) as exc:

        transition_incident(
            db,
            incident_id=incident_id,
            target_status="investigating",
            reason="a" * 1001,
        )

    assert exc.value.code == "invalid_reason"

    assert history_count(db) == 0


def test_missing_incident(environment):

    db, _incident_id = environment

    with pytest.raises(
        IncidentLifecycleError
    ) as exc:

        transition_incident(
            db,
            incident_id=99999,
            target_status="investigating",
        )

    assert exc.value.code == "not_found"

    assert history_count(db) == 0


def test_transition_rollback(environment):

    db, incident_id = environment

    result = transition_incident(
        db,
        incident_id=incident_id,
        target_status="resolved",
        reason="Synthetic rollback test.",
    )

    assert result.changed is True

    assert history_count(db) == 1

    assert audit_count(db) == 1

    db.rollback()

    incident = db.get(
        Incident,
        incident_id,
    )

    assert incident.status == "open"

    assert incident.resolved_at is None

    assert history_count(db) == 0

    assert audit_count(db) == 0
