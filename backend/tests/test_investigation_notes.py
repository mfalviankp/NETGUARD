import pytest

from sqlalchemy import (
    create_engine,
    func,
    select,
)

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database.base import Base

from app.models.incident import Incident
from app.models.security_event import SecurityEvent
from app.models.foundation import AuditLog

from app.models.incident_investigation_note import (
    IncidentInvestigationNote,
)

from app.incidents.investigation_notes import (
    IncidentNoteError,
    create_investigation_note,
    list_investigation_notes,
)


@pytest.fixture
def db():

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
        incident_correlation,
        incident_lifecycle,
        incident_risk_assessment,
        incident_investigation_note,
    )

    engine = create_engine(
        "sqlite://",

        connect_args={
            "check_same_thread": False,
        },

        poolclass=StaticPool,
    )

    Base.metadata.create_all(
        bind=engine
    )

    TestSession = sessionmaker(
        bind=engine,
        autoflush=False,
    )

    try:

        with TestSession() as session:

            linked_event = SecurityEvent(
                id=1,
                title="LAB Linked Event",
                event_type="port_scan",
                severity="high",
                source="manual_test",
                source_ip="192.168.50.20",
                status="new",
            )

            unlinked_event = SecurityEvent(
                id=2,
                title="LAB Unlinked Event",
                event_type="authentication_failure",
                severity="medium",
                source="manual_test",
                source_ip="192.168.50.30",
                status="new",
            )

            incident_record = Incident(
                id=1,
                title="LAB Investigation",
                severity="high",
                status="open",
                risk_score=68,
                events=[linked_event],
            )

            session.add_all([
                incident_record,
                unlinked_event,
            ])

            session.commit()

            yield session

    finally:

        engine.dispose()


def note_count(db):

    return db.scalar(
        select(func.count())
        .select_from(
            IncidentInvestigationNote
        )
    )


def audit_count(db):

    return db.scalar(
        select(func.count())
        .select_from(AuditLog)
        .where(
            AuditLog.action
            == "incident.investigation_note.created"
        )
    )


def test_create_investigation_note(db):

    note = create_investigation_note(
        db,
        incident_id=1,
        category="observation",
        content="  Authorized laboratory event.  ",
    )

    db.commit()

    assert note.id is not None

    assert note.content == (
        "Authorized laboratory event."
    )

    assert note.actor == "local"

    assert note.category == "observation"

    assert note_count(db) == 1

    assert audit_count(db) == 1

    incident = db.get(Incident, 1)

    assert incident.risk_score == 68

    assert incident.status == "open"

    audit = db.scalar(
        select(AuditLog).where(
            AuditLog.action
            == "incident.investigation_note.created"
        )
    )

    assert audit.resource_id == note.id

    assert "content" not in audit.details


def test_linked_security_event(db):

    note = create_investigation_note(
        db,
        incident_id=1,
        category="evidence",
        content="Review security event number one.",
        related_event_id=1,
    )

    db.commit()

    assert note.related_event_id == 1


@pytest.mark.parametrize(
    "event_id",
    [2, 999],
)
def test_reject_unlinked_security_event(
    db,
    event_id,
):

    with pytest.raises(
        IncidentNoteError,
    ) as error:

        create_investigation_note(
            db,
            incident_id=1,
            category="evidence",
            content="Invalid evidence reference.",
            related_event_id=event_id,
        )

    assert error.value.code == "invalid_event"

    assert note_count(db) == 0


def test_missing_incident(db):

    with pytest.raises(
        IncidentNoteError,
    ) as error:

        create_investigation_note(
            db,
            incident_id=999,
            category="observation",
            content="Test note.",
        )

    assert error.value.code == "not_found"


def test_invalid_category(db):

    with pytest.raises(
        IncidentNoteError,
    ) as error:

        create_investigation_note(
            db,
            incident_id=1,
            category="invalid",
            content="Test note.",
        )

    assert error.value.code == "invalid_category"


@pytest.mark.parametrize(
    "content",
    [
        "",
        "   \n",
        "x" * 4001,
    ],
)
def test_invalid_content(
    db,
    content,
):

    with pytest.raises(
        IncidentNoteError,
    ) as error:

        create_investigation_note(
            db,
            incident_id=1,
            category="analysis",
            content=content,
        )

    assert error.value.code == "invalid_content"

    assert note_count(db) == 0


def test_history_order_filter_and_pagination(db):

    first = create_investigation_note(
        db,
        incident_id=1,
        category="observation",
        content="First observation.",
    )

    second = create_investigation_note(
        db,
        incident_id=1,
        category="analysis",
        content="Second analysis.",
    )

    db.commit()

    history = list_investigation_notes(
        db,
        incident_id=1,
    )

    assert history["total"] == 2

    assert history["items"][0].id == second.id

    filtered = list_investigation_notes(
        db,
        incident_id=1,
        category="analysis",
    )

    assert filtered["total"] == 1

    assert filtered["items"][0].id == second.id

    page = list_investigation_notes(
        db,
        incident_id=1,
        offset=1,
        limit=1,
    )

    assert page["total"] == 2

    assert len(page["items"]) == 1

    assert page["items"][0].id == first.id


def test_invalid_pagination(db):

    with pytest.raises(
        IncidentNoteError,
    ) as error:

        list_investigation_notes(
            db,
            incident_id=1,
            offset=-1,
        )

    assert (
        error.value.code
        == "invalid_pagination"
    )


def test_note_transaction_rollback(
    db,
    monkeypatch,
):

    def failed_audit(*args, **kwargs):

        raise SQLAlchemyError(
            "Simulated audit failure"
        )

    monkeypatch.setattr(
        "app.incidents.investigation_notes.add_audit",
        failed_audit,
    )

    with pytest.raises(SQLAlchemyError):

        create_investigation_note(
            db,
            incident_id=1,
            category="decision",
            content="Test transaction rollback.",
        )

    db.rollback()

    assert note_count(db) == 0

    assert audit_count(db) == 0