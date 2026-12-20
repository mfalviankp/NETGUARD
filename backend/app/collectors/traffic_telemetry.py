import logging
from datetime import datetime, timezone

from app.collectors.bandwidth_monitor import sample_bandwidth
from app.collectors.connection_monitor import collect_connections
from app.collectors.protocol_classifier import classify_snapshot


logger = logging.getLogger(__name__)


def collect_telemetry() -> dict:
    errors = []
    bandwidth = None
    connections = None

    try:
        snapshot = sample_bandwidth()

        interfaces = []

        for interface in snapshot.get("interfaces", []):
            interfaces.append({
                "interface_name": interface.get(
                    "interface_name",
                    interface.get("name", "unknown")
                ),
                "status": interface.get("status"),
                "measurement_status": interface.get(
                    "measurement_status"
                ),
                "download_mbps": interface.get(
                    "download_mbps"
                ),
                "upload_mbps": interface.get(
                    "upload_mbps"
                )
            })

        bandwidth = {
            "source": snapshot.get("source"),
            "sample_interval_seconds": snapshot.get(
                "sample_interval_seconds"
            ),
            "total_interfaces": snapshot.get(
                "total_interfaces",
                len(interfaces)
            ),
            "measured_interfaces": snapshot.get(
                "measured_interfaces"
            ),
            "interfaces": interfaces
        }

    except Exception:
        logger.exception("Bandwidth collection failed")
        errors.append("bandwidth_unavailable")

    try:
        snapshot = classify_snapshot(
            collect_connections()
        )

        connections = {
            "source": snapshot.get("source"),
            "total_connections": snapshot.get(
                "total_connections", 0
            ),
            "protocol_counts": snapshot.get(
                "protocol_counts", {}
            ),
            "status_counts": snapshot.get(
                "status_counts", {}
            ),
            "service_counts": snapshot.get(
                "service_counts", {}
            ),
            "classification_counts": snapshot.get(
                "classification_counts", {}
            )
        }

    except Exception:
        logger.exception("Connection collection failed")
        errors.append("connections_unavailable")

    if bandwidth is None and connections is None:
        status = "unavailable"

    elif errors:
        status = "degraded"

    else:
        status = "ready"

    return {
        "type": "traffic.telemetry",
        "schema_version": 1,
        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),
        "status": status,
        "bandwidth": bandwidth,
        "connections": connections,
        "errors": errors
    }
