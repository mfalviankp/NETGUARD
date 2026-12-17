import pytest

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api.bandwidth import router
from app.collectors.bandwidth_monitor import (
    calculate_bandwidth,
    sample_bandwidth,
)


def make_snapshot(
    sampled_at,
    sent,
    received,
    status="up",
    name="Wi-Fi",
):
    return {
        "timestamp": "2026-12-17T10:00:00+00:00",
        "sampled_at": sampled_at,
        "interfaces": [
            {
                "interface_name": name,
                "status": status,
                "bytes_sent": sent,
                "bytes_received": received,
                "link_speed_mbps": 1000,
            }
        ],
    }


def test_bandwidth_calculation():
    previous = make_snapshot(10, 1000, 2000)
    current = make_snapshot(11, 126000, 1252000)

    result = calculate_bandwidth(previous, current)
    interface = result["interfaces"][0]

    assert interface["measurement_status"] == "ready"
    assert interface["upload_mbps"] == pytest.approx(1.0)
    assert interface["download_mbps"] == pytest.approx(10.0)


def test_zero_traffic():
    previous = make_snapshot(10, 1000, 2000)
    current = make_snapshot(11, 1000, 2000)

    result = calculate_bandwidth(previous, current)
    interface = result["interfaces"][0]

    assert interface["upload_mbps"] == 0
    assert interface["download_mbps"] == 0


def test_counter_reset():
    previous = make_snapshot(10, 5000, 8000)
    current = make_snapshot(11, 100, 200)

    result = calculate_bandwidth(previous, current)
    interface = result["interfaces"][0]

    assert interface["measurement_status"] == "counter_reset"
    assert interface["upload_mbps"] is None
    assert interface["download_mbps"] is None


def test_new_interface():
    previous = make_snapshot(
        10, 1000, 2000,
        name="Ethernet",
    )

    current = make_snapshot(
        11, 2000, 4000,
        name="Wi-Fi",
    )

    result = calculate_bandwidth(previous, current)

    assert (
        result["interfaces"][0]["measurement_status"]
        == "warming_up"
    )


def test_down_interface():
    previous = make_snapshot(10, 1000, 2000)

    current = make_snapshot(
        11, 1000, 2000,
        status="down",
    )

    result = calculate_bandwidth(previous, current)

    assert (
        result["interfaces"][0]["measurement_status"]
        == "unavailable"
    )


def test_reconnected_interface():
    previous = make_snapshot(
        10, 1000, 2000,
        status="down",
    )

    current = make_snapshot(
        11, 2000, 4000,
    )

    result = calculate_bandwidth(previous, current)

    assert (
        result["interfaces"][0]["measurement_status"]
        == "warming_up"
    )


def test_invalid_sampling_interval():
    previous = make_snapshot(10, 1000, 2000)
    current = make_snapshot(10, 2000, 4000)

    with pytest.raises(ValueError):
        calculate_bandwidth(previous, current)


def test_bandwidth_sampling(monkeypatch):
    snapshots = iter([
        make_snapshot(10, 1000, 2000),
        make_snapshot(11, 126000, 1252000),
    ])

    monkeypatch.setattr(
        "app.collectors.bandwidth_monitor.collect_traffic",
        lambda: next(snapshots),
    )

    monkeypatch.setattr(
        "app.collectors.bandwidth_monitor.sleep",
        lambda seconds: None,
    )

    result = sample_bandwidth()

    assert result["sample_interval_seconds"] == 1
    assert result["measured_interfaces"] == 1

    assert (
        result["interfaces"][0]["upload_mbps"]
        == pytest.approx(1.0)
    )


def test_bandwidth_api(monkeypatch):
    fake_result = {
        "source": "local_os_counters",
        "sample_interval_seconds": 1,
        "total_interfaces": 1,
        "measured_interfaces": 1,
        "interfaces": [
            {
                "interface_name": "Wi-Fi",
                "measurement_status": "ready",
                "upload_mbps": 1.0,
                "download_mbps": 10.0,
            }
        ],
    }

    monkeypatch.setattr(
        "app.api.bandwidth.sample_bandwidth",
        lambda: fake_result,
    )

    app = FastAPI()
    app.include_router(router)

    with TestClient(app) as client:
        response = client.get("/api/traffic/bandwidth")

    assert response.status_code == 200
    assert response.json() == fake_result