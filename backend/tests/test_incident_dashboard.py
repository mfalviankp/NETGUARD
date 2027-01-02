from datetime import (
    datetime,
    timezone,
)

import pytest

from fastapi import FastAPI
from fastapi.testclient import TestClient

from sqlalchemy import (
    create_engine,
    select,
    func,
)

from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database.base import Base
from app.database.session import get_db
from app.api.incidents import router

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

from app.models.incident import Incident

from app.models.security_event import SecurityEvent

from app.models.foundation import AuditLog

from app.models.incident_lifecycle import (
    IncidentStatusHistory,
)

from app.models.incident_investigation_note import (
    IncidentInvestigationNote,
)

from app.incidents.dashboard import (
    build_incident_dashboard,
)


NOW = datetime(
    2027,
    1,
    2,
    12,
    0,
    tzinfo=timezone.utc,
)


def timestamp(
    year,
    month,
    day,
):

    return datetime(
        year,
        month,
        day,
        8,
        0,
        tzinfo=timezone.utc,
    )


@pytest.fixture
def database():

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
        autocommit=False,
    )

    try:

        yield TestSession

    finally:

        engine.dispose()


@pytest.fixture
def seeded(database):

    with database() as db:

        security_record = SecurityEvent(
            id=1,
            title="Laboratory security event",
            event_type="port_scan",
            severity="high",
            source="manual_test",
        )

        db.add(security_record)

        db.flush()

        incidents = [

            Incident(
                id=1,
                title="Laboratory incident A",
                severity="high",
                status="open",
                risk_score=68,

                created_at=timestamp(
                    2027, 1, 1
                ),

                events=[security_record],
            ),

            Incident(
                id=2,
                title="Laboratory incident B",
                severity="medium",
                status="investigating",
                risk_score=40,

                created_at=timestamp(
                    2027, 1, 2
                ),

                events=[security_record],
            ),

            Incident(
                id=3,
                title="Laboratory incident C",
                severity="critical",
                status="resolved",
                risk_score=85,

                created_at=timestamp(
                    2026, 12, 31
                ),

                resolved_at=timestamp(
                    2027, 1, 1
                ),
            ),

            Incident(
                id=4,
                title="Laboratory incident D",
                severity="low",
                status="false_positive",
                risk_score=10,

                created_at=timestamp(
                    2026, 12, 20
                ),

                resolved_at=timestamp(
                    2026, 12, 20
                ),
            ),

        ]

        db.add_all(incidents)

        db.flush()

        notes = [

            IncidentInvestigationNote(
                incident_id=1,
                category="observation",
                content="Initial lab observation.",
                actor="local",

                created_at=timestamp(
                    2027, 1, 1
                ),
            ),

            IncidentInvestigationNote(
                incident_id=1,
                category="analysis",
                content="Reviewed laboratory findings.",
                actor="local",

                created_at=timestamp(
                    2027, 1, 2
                ),
            ),

            IncidentInvestigationNote(
                incident_id=4,
                category="decision",
                content="Laboratory test review.",
                actor="local",

                created_at=timestamp(
                    2026, 12, 20
                ),
            ),

        ]

        db.add_all(notes)

        history = IncidentStatusHistory(
            incident_id=2,
            from_status="open",
            to_status="investigating",
            transition_type="triage",
            actor="local",

            created_at=timestamp(
                2027, 1, 2
            ),
        )

        db.add(history)

        db.commit()

    return database


@pytest.fixture
def client(seeded):

    app = FastAPI()

    app.include_router(router)

    def override_get_db():

        with seeded() as db:

            yield db

    app.dependency_overrides[
        get_db
    ] = override_get_db

    try:

        with TestClient(app) as test_client:

            yield test_client

    finally:

        app.dependency_overrides.clear()


# ==========================================
# Test dashboard totals
# ==========================================

def test_dashboard_totals(seeded):

    with seeded() as db:

        dashboard = build_incident_dashboard(
            db,
            now=NOW,
        )

    assert dashboard["totals"] == {
        "total_incidents": 4,
        "active_incidents": 2,
        "closed_incidents": 2,
    }


# ==========================================
# Test severity and status distribution
# ==========================================

def test_severity_and_status_distribution(
    seeded,
):

    with seeded() as db:

        dashboard = build_incident_dashboard(
            db,
            now=NOW,
        )

    assert dashboard["severity_counts"] == {

        "critical": 1,

        "high": 1,

        "medium": 1,

        "low": 1,

        "info": 0,
    }

    assert dashboard["status_counts"] == {

        "open": 1,

        "investigating": 1,

        "resolved": 1,

        "false_positive": 1,
    }


# ==========================================
# Test risk score distribution
# ==========================================

def test_risk_statistics(seeded):

    with seeded() as db:

        dashboard = build_incident_dashboard(
            db,
            now=NOW,
        )

    risk = dashboard["risk"]

    assert risk["average_score"] == 50.75

    assert risk["highest_score"] == 85

    assert risk["level_counts"] == {

        "critical": 1,

        "high": 1,

        "medium": 1,

        "low": 0,

        "info": 1,
    }


# ==========================================
# Test investigation activity
# ==========================================

def test_investigation_activity(seeded):

    with seeded() as db:

        dashboard = build_incident_dashboard(
            db,
            now=NOW,
        )

    assert dashboard["activity"] == {

        "total_notes": 3,

        "incidents_with_notes": 2,

        "total_status_transitions": 1,

        "distinct_linked_events": 1,
    }


# ==========================================
# Test historical activity trend
# ==========================================

def test_activity_trend(seeded):

    with seeded() as db:

        dashboard = build_incident_dashboard(
            db,
            days=3,
            now=NOW,
        )

    trend = dashboard["trend"]

    assert trend["start_date"] == "2026-12-31"

    assert trend["end_date"] == "2027-01-02"

    assert trend["timezone"] == "UTC"

    assert trend["series"] == [

        {
            "date": "2026-12-31",
            "incidents_created": 1,
            "notes_created": 0,
            "status_transitions": 0,
        },

        {
            "date": "2027-01-01",
            "incidents_created": 1,
            "notes_created": 1,
            "status_transitions": 0,
        },

        {
            "date": "2027-01-02",
            "incidents_created": 1,
            "notes_created": 1,
            "status_transitions": 1,
        },
    ]


# ==========================================
# Test empty database
# ==========================================

def test_empty_dashboard(database):

    with database() as db:

        dashboard = build_incident_dashboard(
            db,
            days=7,
            now=NOW,
        )

    assert dashboard["totals"][
        "total_incidents"
    ] == 0

    assert dashboard["risk"][
        "average_score"
    ] is None

    assert dashboard["risk"][
        "highest_score"
    ] is None

    assert len(
        dashboard["trend"]["series"]
    ) == 7

    assert all(

        item["incidents_created"] == 0

        and item["notes_created"] == 0

        and item["status_transitions"] == 0

        for item in dashboard["trend"]["series"]

    )


# ==========================================
# Test day range validation
# ==========================================

@pytest.mark.parametrize(
    "days",
    [0, 91, -1, True],
)
def test_invalid_dashboard_days(
    seeded,
    days,
):

    with seeded() as db:

        with pytest.raises(ValueError):

            build_incident_dashboard(
                db,
                days=days,
                now=NOW,
            )


# ==========================================
# Test API endpoint registration
# ==========================================

def test_dashboard_api(client):

    response = client.get(

        "/api/incidents/dashboard",

        params={
            "days": 14,
        },

    )

    assert response.status_code == 200

    result = response.json()

    assert result["totals"][
        "total_incidents"
    ] == 4

    assert result["trend"]["days"] == 14

    assert len(
        result["trend"]["series"]
    ) == 14


# ==========================================
# Test invalid API parameters
# ==========================================

@pytest.mark.parametrize(
    "days",
    [0, 91, "invalid"],
)
def test_dashboard_api_validation(
    client,
    days,
):

    response = client.get(

        "/api/incidents/dashboard",

        params={
            "days": days,
        },

    )

    assert response.status_code == 422


# ==========================================
# Test read-only behavior
# ==========================================

def test_dashboard_read_only(seeded):

    with seeded() as db:

        before = db.scalar(

            select(func.count())

            .select_from(AuditLog)

        )

        for _ in range(2):

            build_incident_dashboard(
                db,
                now=NOW,
            )

        after = db.scalar(

            select(func.count())

            .select_from(AuditLog)

        )

        saved = db.get(
            Incident,
            1,
        )

        assert before == after

        assert saved.status == "open"

        assert saved.risk_score == 68