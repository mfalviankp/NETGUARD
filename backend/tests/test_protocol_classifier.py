from fastapi.testclient import TestClient

from app.main import app
from app.collectors.protocol_classifier import (
    classify_connection,
    classify_snapshot,
)


def make_connection(
    protocol="TCP",
    local_port=54321,
    remote_port=443,
):
    return {
        "protocol": protocol,
        "family": "IPv4",
        "local_ip": "192.168.50.10",
        "local_port": local_port,
        "remote_ip": "192.168.50.20",
        "remote_port": remote_port,
        "status": "ESTABLISHED",
        "pid": 1234,
    }


def test_https_classification():
    result = classify_connection(make_connection())

    assert result["service"] == "HTTPS"
    assert result["classification_status"] == "port_hint"
    assert result["matched_endpoint"] == "remote"


def test_local_ssh_classification():
    result = classify_connection(
        make_connection(local_port=22, remote_port=54321)
    )

    assert result["service"] == "SSH"
    assert result["matched_endpoint"] == "local"


def test_udp_dns_classification():
    result = classify_connection(
        make_connection(protocol="UDP", remote_port=53)
    )

    assert result["service"] == "DNS"


def test_tcp_ntp_is_unknown():
    result = classify_connection(
        make_connection(protocol="TCP", remote_port=123)
    )

    assert result["service"] == "UNKNOWN"


def test_unknown_service():
    result = classify_connection(
        make_connection(local_port=54321, remote_port=54322)
    )

    assert result["service"] == "UNKNOWN"
    assert result["classification_status"] == "unknown"
    assert result["matched_endpoint"] is None


def test_ambiguous_service():
    result = classify_connection(
        make_connection(local_port=22, remote_port=443)
    )

    assert result["service"] == "AMBIGUOUS"
    assert result["classification_status"] == "ambiguous"


def test_dhcp_same_service():
    result = classify_connection(
        make_connection(
            protocol="UDP",
            local_port=68,
            remote_port=67,
        )
    )

    assert result["service"] == "DHCP"
    assert result["matched_endpoint"] == "both"


def test_classification_summary():
    snapshot = {
        "total_connections": 3,
        "connections": [
            make_connection(),
            make_connection(protocol="UDP", remote_port=53),
            make_connection(remote_port=54322),
        ],
    }

    result = classify_snapshot(snapshot)

    assert result["service_counts"] == {
        "DNS": 1,
        "HTTPS": 1,
        "UNKNOWN": 1,
    }

    assert result["classification_counts"] == {
        "port_hint": 2,
        "ambiguous": 0,
        "unknown": 1,
    }

    assert "service" not in snapshot["connections"][0]


def test_service_filter_api(monkeypatch):
    fake_snapshot = {
        "source": "local_os_sockets",
        "timestamp": "2026-12-18T10:00:00+00:00",
        "total_connections": 3,
        "protocol_counts": {
            "TCP": 2,
            "UDP": 1,
        },
        "status_counts": {
            "ESTABLISHED": 3,
        },
        "connections": [
            make_connection(),
            make_connection(remote_port=80),
            make_connection(protocol="UDP", remote_port=53),
        ],
    }

    monkeypatch.setattr(
        "app.api.connections.collect_connections",
        lambda: fake_snapshot,
    )

    client = TestClient(app)

    try:
        response = client.get(
            "/api/traffic/connections",
            params={
                "service": "https",
                "protocol": "TCP",
            },
        )

        assert response.status_code == 200

        result = response.json()

        assert result["total_connections"] == 3
        assert result["matched_connections"] == 1
        assert result["returned_connections"] == 1
        assert result["connections"][0]["service"] == "HTTPS"
        assert result["service_counts"]["DNS"] == 1

    finally:
        client.close()
