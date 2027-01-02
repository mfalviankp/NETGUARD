from datetime import datetime, timezone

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

from app.models.foundation import AuditLog


@pytest.fixture
def environment():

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

    created_at = datetime(
        2027,
        1,
        1,
        8,
        0,
        tzinfo=timezone.utc,
    )

    with TestSession() as db:

        db.add_all([

            Incident(
                id=1,
                title="Lab 100% check",
                severity="high",
                status="open",
                risk_score=68,
                source_ip="192.168.50.20",
                created_at=created_at,
            ),

            Incident(
                id=2,
                title="Resolved laboratory incident",
                severity="critical",
                status="resolved",
                risk_score=95,
                created_at=created_at,
            ),

            Incident(
                id=3,
                title="Laboratory authentication review",
                severity="medium",
                status="investigating",
                risk_score=40,
                created_at=created_at,
            ),

            Incident(
                id=4,
                title="Critical laboratory review",
                severity="critical",
                status="open",
                risk_score=68,
                created_at=created_at,
            ),

            Incident(
                id=5,
                title="Dismissed laboratory record",
                severity="info",
                status="false_positive",
                risk_score=5,
                created_at=created_at,
            ),

            Incident(
                id=6,
                title="Lab 1000 check",
                severity="high",
                status="open",
                risk_score=68,
                created_at=created_at,
            ),

        ])

        db.commit()


    app = FastAPI()

    app.include_router(router)


    def override_get_db():

        with TestSession() as db:

            yield db


    app.dependency_overrides[
        get_db
    ] = override_get_db


    try:

        with TestClient(app) as client:

            yield client, TestSession

    finally:

        app.dependency_overrides.clear()

        engine.dispose()


QUEUE_URL = "/api/incidents/queue"


def get_ids(result):

    return [

        item["id"]

        for item in result["items"]

    ]


# ==========================================
# Priority sorting
# ==========================================

def test_priority_sorting(environment):

    client, _ = environment

    response = client.get(
        QUEUE_URL
    )

    assert response.status_code == 200

    result = response.json()

    assert result["total"] == 6

    assert result["sort"] == "priority"

    assert get_ids(result) == [
        4,
        6,
        1,
        3,
        2,
        5,
    ]


# ==========================================
# Risk sorting
# ==========================================

def test_risk_sorting(environment):

    client, _ = environment

    response = client.get(

        QUEUE_URL,

        params={
            "sort": "risk_desc",
        },

    )

    assert response.status_code == 200

    assert get_ids(
        response.json()
    ) == [
        2,
        4,
        6,
        1,
        3,
        5,
    ]


# ==========================================
# Severity sorting
# ==========================================

def test_severity_sorting(environment):

    client, _ = environment

    response = client.get(

        QUEUE_URL,

        params={
            "sort": "severity_desc",
        },

    )

    assert response.status_code == 200

    assert get_ids(
        response.json()
    ) == [
        2,
        4,
        6,
        1,
        3,
        5,
    ]


# ==========================================
# Oldest and newest sorting
# ==========================================

def test_date_sorting(environment):

    client, _ = environment

    newest = client.get(

        QUEUE_URL,

        params={
            "sort": "newest",
        },

    )

    oldest = client.get(

        QUEUE_URL,

        params={
            "sort": "oldest",
        },

    )

    assert newest.status_code == 200

    assert oldest.status_code == 200

    assert get_ids(
        newest.json()
    ) == [
        6, 5, 4, 3, 2, 1
    ]

    assert get_ids(
        oldest.json()
    ) == [
        1, 2, 3, 4, 5, 6
    ]


# ==========================================
# Combined filters
# ==========================================

def test_combined_filters(environment):

    client, _ = environment

    response = client.get(

        QUEUE_URL,

        params={

            "status": "open",

            "severity": "high",

            "min_risk_score": 60,

            "max_risk_score": 70,

        },

    )

    assert response.status_code == 200

    result = response.json()

    assert result["total"] == 2

    assert get_ids(result) == [6, 1]


# ==========================================
# Literal search
# ==========================================

def test_search(environment):

    client, _ = environment

    response = client.get(

        QUEUE_URL,

        params={
            "q": "LAB 100%",
        },

    )

    assert response.status_code == 200

    assert get_ids(
        response.json()
    ) == [1]


def test_search_incident_id(environment):

    client, _ = environment

    response = client.get(

        QUEUE_URL,

        params={
            "q": "#4",
        },

    )

    assert response.status_code == 200

    assert get_ids(
        response.json()
    ) == [4]


def test_search_ip(environment):

    client, _ = environment

    response = client.get(

        QUEUE_URL,

        params={
            "q": "192.168.50.20",
        },

    )

    assert response.status_code == 200

    assert get_ids(
        response.json()
    ) == [1]


# ==========================================
# Pagination
# ==========================================

def test_pagination(environment):

    client, _ = environment

    response = client.get(

        QUEUE_URL,

        params={
            "offset": 2,
            "limit": 2,
        },

    )

    assert response.status_code == 200

    result = response.json()

    assert result["total"] == 6

    assert result["offset"] == 2

    assert result["limit"] == 2

    assert get_ids(result) == [1, 3]


def test_empty_search(environment):

    client, _ = environment

    response = client.get(

        QUEUE_URL,

        params={
            "q": "nonexistent incident record",
        },

    )

    assert response.status_code == 200

    result = response.json()

    assert result["total"] == 0

    assert result["items"] == []


# ==========================================
# Invalid risk range
# ==========================================

def test_invalid_risk_range(environment):

    client, _ = environment

    response = client.get(

        QUEUE_URL,

        params={
            "min_risk_score": 80,
            "max_risk_score": 20,
        },

    )

    assert response.status_code == 422


# ==========================================
# Invalid query parameters
# ==========================================

@pytest.mark.parametrize(
    "params",
    [

        {"status": "invalid"},

        {"severity": "invalid"},

        {"sort": "invalid"},

        {"min_risk_score": -1},

        {"max_risk_score": 101},

        {"offset": -1},

        {"limit": 0},

        {"limit": 101},

        {"q": "x" * 101},

    ],
)
def test_invalid_parameters(
    environment,
    params,
):

    client, _ = environment

    response = client.get(

        QUEUE_URL,

        params=params,

    )

    assert response.status_code == 422


# ==========================================
# Backward compatibility
# ==========================================

def test_existing_incident_list(environment):

    client, _ = environment

    response = client.get(
        "/api/incidents"
    )

    assert response.status_code == 200

    assert isinstance(
        response.json(),
        list,
    )

    assert len(
        response.json()
    ) == 6


# ==========================================
# Read-only behavior
# ==========================================

def test_queue_read_only(environment):

    client, TestSession = environment

    with TestSession() as db:

        before = db.scalar(

            select(func.count())

            .select_from(AuditLog)

        )

    for _ in range(2):

        response = client.get(
            QUEUE_URL
        )

        assert response.status_code == 200

    with TestSession() as db:

        after = db.scalar(

            select(func.count())

            .select_from(AuditLog)

        )

        incident = db.get(
            Incident,
            1,
        )

        assert before == after

        assert incident.status == "open"

        assert incident.risk_score == 68