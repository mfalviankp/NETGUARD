import asyncio
from contextlib import asynccontextmanager

import pytest

from fastapi import FastAPI, WebSocketDisconnect
from fastapi.testclient import TestClient

from app.api.traffic_stream import router
from app.collectors import traffic_telemetry
from app.collectors.telemetry_hub import TelemetryHub


def fake_bandwidth():
    return {
        "source": "test",
        "sample_interval_seconds": 1,
        "total_interfaces": 1,
        "measured_interfaces": 1,
        "interfaces": [
            {
                "interface_name": "Lab",
                "status": "up",
                "measurement_status": "measured",
                "download_mbps": 10.0,
                "upload_mbps": 2.0
            }
        ]
    }


def fake_connections():
    return {
        "source": "test",
        "total_connections": 10,
        "protocol_counts": {"TCP": 10},
        "status_counts": {"ESTABLISHED": 10},
        "service_counts": {"HTTPS": 10},
        "classification_counts": {"port_hint": 10},
        "connections": [
            {"pid": 1234}
        ]
    }


def fake_snapshot():
    return {
        "type": "traffic.telemetry",
        "schema_version": 1,
        "status": "ready",
        "bandwidth": fake_bandwidth(),
        "connections": {
            "total_connections": 10
        },
        "errors": []
    }


def configure_collectors(monkeypatch):
    monkeypatch.setattr(
        traffic_telemetry,
        "sample_bandwidth",
        fake_bandwidth
    )

    monkeypatch.setattr(
        traffic_telemetry,
        "collect_connections",
        fake_connections
    )

    monkeypatch.setattr(
        traffic_telemetry,
        "classify_snapshot",
        lambda snapshot: snapshot
    )


def test_collect_telemetry(monkeypatch):

    configure_collectors(monkeypatch)

    result = traffic_telemetry.collect_telemetry()

    assert result["status"] == "ready"

    assert result["bandwidth"]["interfaces"][0][
        "download_mbps"
    ] == 10.0

    assert result["connections"][
        "total_connections"
    ] == 10

    assert "connections" not in result["connections"]
    assert result["errors"] == []


@pytest.mark.parametrize(
    "bandwidth_failed,connections_failed,expected",
    [
        (True, False, "degraded"),
        (False, True, "degraded"),
        (True, True, "unavailable")
    ]
)
def test_collector_failure(
    monkeypatch,
    bandwidth_failed,
    connections_failed,
    expected
):

    configure_collectors(monkeypatch)

    def fail():
        raise OSError("Test collector unavailable")

    if bandwidth_failed:
        monkeypatch.setattr(
            traffic_telemetry,
            "sample_bandwidth",
            fail
        )

    if connections_failed:
        monkeypatch.setattr(
            traffic_telemetry,
            "collect_connections",
            fail
        )

    result = traffic_telemetry.collect_telemetry()

    assert result["status"] == expected
    assert result["errors"]


def test_shared_telemetry_hub():

    async def scenario():

        calls = 0

        def collector():
            nonlocal calls
            calls += 1
            return fake_snapshot()

        hub = TelemetryHub(
            collector=collector,
            interval_seconds=60
        )

        first = hub.subscribe()
        second = hub.subscribe()

        try:

            first_data = await asyncio.wait_for(
                first.get(),
                timeout=3
            )

            second_data = await asyncio.wait_for(
                second.get(),
                timeout=3
            )

            first.task_done()
            second.task_done()

            assert first_data == second_data
            assert calls == 1
            assert hub.subscriber_count == 2

        finally:
            hub.unsubscribe(first)
            hub.unsubscribe(second)

            await hub.stop()

        assert hub.subscriber_count == 0

    asyncio.run(scenario())


def create_test_app():

    @asynccontextmanager
    async def lifespan(app):

        app.state.traffic_telemetry = TelemetryHub(
            collector=fake_snapshot,
            interval_seconds=0.05
        )

        try:
            yield

        finally:
            await app.state.traffic_telemetry.stop()

    app = FastAPI(lifespan=lifespan)
    app.include_router(router)

    return app


def test_websocket_stream():

    with TestClient(create_test_app()) as client:

        with client.websocket_connect(
            "/api/traffic/ws",
            headers={
                "origin": "http://127.0.0.1:5173"
            }
        ) as websocket:

            first = websocket.receive_json()
            second = websocket.receive_json()

            assert first["status"] == "ready"
            assert second["status"] == "ready"

            assert first["type"] == "traffic.telemetry"

            assert first["connections"][
                "total_connections"
            ] == 10


def test_websocket_rejects_unknown_origin():

    with TestClient(create_test_app()) as client:

        with pytest.raises(WebSocketDisconnect):

            with client.websocket_connect(
                "/api/traffic/ws",
                headers={
                    "origin": "https://example.com"
                }
            ):
                pass
