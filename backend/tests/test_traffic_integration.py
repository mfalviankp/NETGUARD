import asyncio
from datetime import datetime, timezone
from types import SimpleNamespace

from fastapi.testclient import TestClient

import app.main as main_module

from app.collectors.telemetry_hub import TelemetryHub


def create_snapshot():

    return {
        "type": "traffic.telemetry",
        "schema_version": 1,
        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),
        "status": "ready",
        "bandwidth": {
            "source": "test",
            "sample_interval_seconds": 1.0,
            "total_interfaces": 1,
            "measured_interfaces": 1,
            "interfaces": [
                {
                    "interface_name": "Lab Interface",
                    "status": None,
                    "measurement_status": "ready",
                    "download_mbps": 5.0,
                    "upload_mbps": 2.0
                }
            ]
        },
        "connections": {
            "source": "test",
            "total_connections": 10,
            "protocol_counts": {
                "TCP": 8,
                "UDP": 2
            },
            "status_counts": {
                "ESTABLISHED": 8,
                "NONE": 2
            },
            "service_counts": {
                "HTTPS": 8,
                "DNS": 2
            },
            "classification_counts": {
                "port_hint": 10
            }
        },
        "errors": []
    }


def test_slow_subscriber_receives_latest_snapshot():

    async def scenario():

        hub = TelemetryHub(
            collector=create_snapshot,
            interval_seconds=60
        )

        queue = hub.subscribe()

        try:

            first = create_snapshot()
            second = create_snapshot()

            first["sequence"] = 1
            second["sequence"] = 2

            hub._broadcast(first)
            hub._broadcast(second)

            assert queue.qsize() == 1

            latest = queue.get_nowait()

            queue.task_done()

            assert latest["sequence"] == 2

        finally:

            hub.unsubscribe(queue)

            await hub.stop()

        assert hub.subscriber_count == 0

    asyncio.run(scenario())


def test_sampling_pauses_and_resumes():

    async def scenario():

        calls = 0

        def collector():

            nonlocal calls

            calls += 1

            return create_snapshot()

        hub = TelemetryHub(
            collector=collector,
            interval_seconds=0.1
        )

        first = hub.subscribe()

        try:

            await asyncio.wait_for(
                first.get(),
                timeout=3
            )

            first.task_done()

            hub.unsubscribe(first)

            calls_at_disconnect = calls

            await asyncio.sleep(0.35)

            assert calls == calls_at_disconnect

            assert hub.subscriber_count == 0

            second = hub.subscribe()

            try:

                result = await asyncio.wait_for(
                    second.get(),
                    timeout=3
                )

                second.task_done()

                assert result["status"] == "ready"

                assert calls > calls_at_disconnect

            finally:

                hub.unsubscribe(second)

        finally:

            await hub.stop()

    asyncio.run(scenario())


def test_main_application_websocket(monkeypatch):

    lifecycle = []

    monkeypatch.setattr(
        main_module,
        "init_db",
        lambda: lifecycle.append("initialized")
    )

    monkeypatch.setattr(
        main_module,
        "engine",
        SimpleNamespace(
            dispose=lambda: lifecycle.append("disposed")
        )
    )

    monkeypatch.setattr(
        main_module,
        "TelemetryHub",
        lambda **kwargs: TelemetryHub(
            collector=create_snapshot,
            interval_seconds=0.05
        )
    )

    with TestClient(main_module.app) as client:

        for _ in range(2):

            with client.websocket_connect(
                "/api/traffic/ws",
                headers={
                    "origin": "http://127.0.0.1:5173"
                }
            ) as websocket:

                snapshot = websocket.receive_json()

                assert snapshot["type"] == "traffic.telemetry"

                assert snapshot["status"] == "ready"

                assert snapshot["connections"][
                    "total_connections"
                ] == 10

            assert (
                main_module.app.state
                .traffic_telemetry.subscriber_count == 0
            )

    assert lifecycle == [
        "initialized",
        "disposed"
    ]
