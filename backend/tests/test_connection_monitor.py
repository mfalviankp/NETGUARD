import socket

from types import SimpleNamespace

import psutil
import pytest

from fastapi.testclient import TestClient

from app.main import app

from app.collectors.connection_monitor import (
    collect_connections,
)


def make_connection(
    protocol="TCP",
    family=socket.AF_INET,
    local=("192.168.50.10", 54321),
    remote=("192.168.50.20", 443),
    status="ESTABLISHED",
    pid=1234,
):

    socket_type = (
        socket.SOCK_STREAM
        if protocol == "TCP"
        else socket.SOCK_DGRAM
    )

    return SimpleNamespace(
        family=family,
        type=socket_type,
        laddr=local,
        raddr=remote,
        status=status,
        pid=pid,
    )


def mock_connections(monkeypatch, connections):

    monkeypatch.setattr(
        "psutil.net_connections",
        lambda **kwargs: connections,
    )


@pytest.fixture
def client():

    test_client = TestClient(app)

    try:

        yield test_client

    finally:

        test_client.close()


# TEST 1: TCP connection

def test_tcp_connection(monkeypatch):

    mock_connections(
        monkeypatch,
        [make_connection()],
    )

    result = collect_connections()

    assert result["total_connections"] == 1

    assert result["protocol_counts"]["TCP"] == 1

    connection = result["connections"][0]

    assert connection["protocol"] == "TCP"

    assert connection["family"] == "IPv4"

    assert connection["local_ip"] == "192.168.50.10"

    assert connection["remote_ip"] == "192.168.50.20"

    assert connection["remote_port"] == 443

    assert connection["status"] == "ESTABLISHED"

    assert connection["pid"] == 1234


# TEST 2: UDP socket

def test_udp_socket(monkeypatch):

    mock_connections(
        monkeypatch,
        [
            make_connection(
                protocol="UDP",
                local=("192.168.50.10", 53),
                remote=(),
                status="NONE",
            )
        ],
    )

    result = collect_connections()

    connection = result["connections"][0]

    assert connection["protocol"] == "UDP"

    assert connection["remote_ip"] is None

    assert connection["remote_port"] is None

    assert connection["status"] == "NONE"

    assert result["protocol_counts"]["UDP"] == 1


# TEST 3: IPv6 connection

def test_ipv6_connection(monkeypatch):

    mock_connections(
        monkeypatch,
        [
            make_connection(
                family=socket.AF_INET6,
                local=("::1", 54321),
                remote=("::1", 8000),
            )
        ],
    )

    result = collect_connections()

    connection = result["connections"][0]

    assert connection["family"] == "IPv6"

    assert connection["local_ip"] == "::1"

    assert connection["remote_ip"] == "::1"


# TEST 4: Unsupported socket type

def test_unsupported_socket_is_ignored(monkeypatch):

    connection = make_connection()

    connection.type = socket.SOCK_RAW

    mock_connections(
        monkeypatch,
        [connection],
    )

    result = collect_connections()

    assert result["total_connections"] == 0

    assert result["connections"] == []


# TEST 5: Empty connection list

def test_empty_connections(monkeypatch):

    mock_connections(
        monkeypatch,
        [],
    )

    result = collect_connections()

    assert result["total_connections"] == 0

    assert result["protocol_counts"]["TCP"] == 0

    assert result["protocol_counts"]["UDP"] == 0

    assert result["connections"] == []


# TEST 6: API filtering and pagination

def test_connections_api_filter_and_pagination(
    monkeypatch,
    client,
):

    mock_connections(
        monkeypatch,
        [
            make_connection(),

            make_connection(
                local=("192.168.50.10", 54322),
            ),

            make_connection(
                protocol="UDP",
                remote=(),
            ),
        ],
    )

    response = client.get(
        "/api/traffic/connections",
        params={
            "protocol": "TCP",
            "offset": 1,
            "limit": 1,
        },
    )

    assert response.status_code == 200

    result = response.json()

    assert result["total_connections"] == 3

    assert result["matched_connections"] == 2

    assert result["returned_connections"] == 1

    assert len(result["connections"]) == 1

    assert result["connections"][0]["protocol"] == "TCP"

    assert result["connections"][0]["local_port"] == 54322


# TEST 7: Invalid API parameters

def test_connections_api_validation(client):

    response = client.get(
        "/api/traffic/connections",
        params={"protocol": "INVALID"},
    )

    assert response.status_code == 422

    response = client.get(
        "/api/traffic/connections",
        params={"limit": 0},
    )

    assert response.status_code == 422

    response = client.get(
        "/api/traffic/connections",
        params={"offset": -1},
    )

    assert response.status_code == 422


# TEST 8: Handle access denied

def test_connections_api_access_denied(
    monkeypatch,
    client,
):

    def raise_access_denied(**kwargs):

        raise psutil.AccessDenied()

    monkeypatch.setattr(
        "psutil.net_connections",
        raise_access_denied,
    )

    response = client.get(
        "/api/traffic/connections"
    )

    assert response.status_code == 503

    assert response.json()["detail"] == (
        "Local connection information unavailable"
    )