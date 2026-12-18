from datetime import datetime, timezone

import pytest

from fastapi.testclient import TestClient

from scapy.all import IP, TCP, wrpcap

from sqlalchemy import create_engine, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.main import app

from app.database.base import Base
from app.database.session import get_db

from app.models.traffic_flow import TrafficFlow

from app.models.traffic_capture_import import (
    TrafficCaptureImport,
)

from app.collectors.flow_importer import (
    import_pcap,
)


@pytest.fixture
def session_factory():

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

    factory = sessionmaker(
        bind=engine,
        autoflush=False,
    )

    try:

        yield factory

    finally:

        engine.dispose()


@pytest.fixture
def client(session_factory):

    def override_get_db():

        with session_factory() as db:

            yield db

    previous = app.dependency_overrides.copy()

    app.dependency_overrides[get_db] = override_get_db

    test_client = TestClient(app)

    try:

        yield test_client

    finally:

        test_client.close()

        app.dependency_overrides.clear()

        app.dependency_overrides.update(previous)


def create_capture(tmp_path, separate_flows=False):

    first = (
        IP(
            src="192.168.50.20",
            dst="192.168.50.10",
        )
        / TCP(
            sport=50000,
            dport=443,
        )
    )

    second = (
        IP(
            src="192.168.50.20",
            dst="192.168.50.10",
        )
        / TCP(
            sport=50001 if separate_flows else 50000,
            dport=443,
        )
    )

    first.time = 1000

    second.time = 1001

    path = tmp_path / "test_lab.pcap"

    wrpcap(
        str(path),
        [first, second],
    )

    return path


def add_flow(
    db,
    protocol="TCP",
    source="synthetic_pcap",
    hour=10,
    minute=0,
    byte_count=80,
    packet_count=2,
):

    timestamp = datetime(
        2026, 12, 18,
        hour, minute,
        tzinfo=timezone.utc,
    )

    flow = TrafficFlow(
        source_ip="192.168.50.20",
        destination_ip="192.168.50.10",

        source_port=(
            None if protocol == "ICMP" else 50000
        ),

        destination_port=(
            None if protocol == "ICMP" else 443
        ),

        protocol=protocol,

        bytes_count=byte_count,

        packets_count=packet_count,

        source=source,

        started_at=timestamp,

        ended_at=timestamp,
    )

    db.add(flow)


# TEST 1: PCAP import

def test_pcap_import(
    tmp_path,
    session_factory,
):

    path = create_capture(tmp_path)

    with session_factory() as db:

        result = import_pcap(
            db,
            path,
            synthetic=True,
        )

        assert result["duplicate"] is False

        assert result["source"] == "synthetic_pcap"

        assert result["imported_flows"] == 1

        assert result["total_bytes"] == 80

        count = db.scalar(
            select(
                func.count(TrafficFlow.id)
            )
        )

        assert count == 1


# TEST 2: Duplicate protection

def test_duplicate_pcap_import(
    tmp_path,
    session_factory,
):

    path = create_capture(tmp_path)

    with session_factory() as db:

        first = import_pcap(
            db,
            path,
            synthetic=True,
        )

        second = import_pcap(
            db,
            path,
            synthetic=False,
        )

        assert first["duplicate"] is False

        assert second["duplicate"] is True

        assert first["import_id"] == second["import_id"]

        assert second["source"] == "synthetic_pcap"

        assert db.scalar(
            select(func.count(TrafficFlow.id))
        ) == 1

        assert db.scalar(
            select(
                func.count(TrafficCaptureImport.id)
            )
        ) == 1


# TEST 3: Import transaction rollback

def test_import_rollback(
    tmp_path,
    session_factory,
    monkeypatch,
):

    from app.collectors.flow_collector import (
        collect_pcap,
    )

    path = create_capture(
        tmp_path,
        separate_flows=True,
    )

    def invalid_capture(path, synthetic=False):

        result = collect_pcap(
            path,
            synthetic=synthetic,
        )

        result["flows"][1]["source_ip"] = None

        return result

    monkeypatch.setattr(
        "app.collectors.flow_importer.collect_pcap",
        invalid_capture,
    )

    with session_factory() as db:

        with pytest.raises(IntegrityError):

            import_pcap(
                db,
                path,
                synthetic=True,
            )

        assert db.scalar(
            select(func.count(TrafficFlow.id))
        ) == 0

        assert db.scalar(
            select(
                func.count(TrafficCaptureImport.id)
            )
        ) == 0


# TEST 4: Source separation

def test_history_source_filter(
    client,
    session_factory,
):

    with session_factory() as db:

        add_flow(
            db,
            source="synthetic_pcap",
        )

        add_flow(
            db,
            source="offline_lab_pcap",
        )

        add_flow(
            db,
            source="manual_test",
        )

        db.commit()

    response = client.get(
        "/api/traffic/history",
        params={
            "source": "synthetic_pcap",
        },
    )

    assert response.status_code == 200

    assert len(response.json()) == 1

    assert (
        response.json()[0]["source"]
        == "synthetic_pcap"
    )

    default_response = client.get(
        "/api/traffic/history"
    )

    assert default_response.status_code == 200

    assert len(default_response.json()) == 1

    assert (
        default_response.json()[0]["source"]
        == "offline_lab_pcap"
    )


# TEST 5: Protocol aggregation

def test_protocol_aggregation(
    client,
    session_factory,
):

    with session_factory() as db:

        add_flow(
            db,
            protocol="TCP",
            byte_count=80,
            packet_count=2,
        )

        add_flow(
            db,
            protocol="UDP",
            byte_count=28,
            packet_count=1,
        )

        add_flow(
            db,
            protocol="ICMP",
            byte_count=28,
            packet_count=1,
        )

        db.commit()

    response = client.get(
        "/api/traffic/history/summary",
        params={
            "source": "synthetic_pcap",
        },
    )

    assert response.status_code == 200

    result = response.json()

    assert result["total_flows"] == 3

    assert result["total_bytes"] == 136

    assert result["total_packets"] == 4

    assert result["protocols"]["TCP"]["flows"] == 1

    assert result["protocols"]["UDP"]["bytes"] == 28

    assert result["protocols"]["ICMP"]["packets"] == 1


# TEST 6: Date range filtering

def test_history_date_range(
    client,
    session_factory,
):

    with session_factory() as db:

        add_flow(db, hour=10)

        add_flow(db, hour=11)

        db.commit()

    response = client.get(
        "/api/traffic/history",
        params={
            "source": "synthetic_pcap",
            "start": "2026-12-18T10:00:00Z",
            "end": "2026-12-18T11:00:00Z",
        },
    )

    assert response.status_code == 200

    assert len(response.json()) == 1

    invalid = client.get(
        "/api/traffic/history",
        params={
            "start": "2026-12-18T12:00:00Z",
            "end": "2026-12-18T10:00:00Z",
        },
    )

    assert invalid.status_code == 422


# TEST 7: Hourly and daily aggregation

def test_time_aggregation(
    client,
    session_factory,
):

    with session_factory() as db:

        add_flow(
            db,
            hour=10,
            minute=0,
        )

        add_flow(
            db,
            hour=10,
            minute=30,
        )

        add_flow(
            db,
            hour=11,
        )

        db.commit()

    hourly = client.get(
        "/api/traffic/history/summary",
        params={
            "source": "synthetic_pcap",
            "bucket": "hour",
        },
    )

    assert hourly.status_code == 200

    assert len(hourly.json()["series"]) == 2

    assert hourly.json()["series"][0]["flows"] == 2

    daily = client.get(
        "/api/traffic/history/summary",
        params={
            "source": "synthetic_pcap",
            "bucket": "day",
        },
    )

    assert daily.status_code == 200

    assert len(daily.json()["series"]) == 1

    assert daily.json()["series"][0]["flows"] == 3


# TEST 8: Empty traffic history

def test_empty_history(client):

    response = client.get(
        "/api/traffic/history/summary"
    )

    assert response.status_code == 200

    result = response.json()

    assert result["total_flows"] == 0

    assert result["total_bytes"] == 0

    assert result["total_packets"] == 0

    assert result["protocols"] == {}

    assert result["series"] == []
