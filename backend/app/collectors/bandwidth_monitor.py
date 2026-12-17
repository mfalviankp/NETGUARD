from time import sleep

from app.collectors.traffic_collector import (
    collect_traffic,
)


def calculate_bandwidth(
    previous: dict,
    current: dict,
) -> dict:

    elapsed = (
        current["sampled_at"]
        - previous["sampled_at"]
    )

    if elapsed <= 0:
        raise ValueError(
            "Sampling interval must be positive"
        )

    previous_interfaces = {
        interface["interface_name"]: interface
        for interface in previous["interfaces"]
    }

    results = []

    for interface in current["interfaces"]:

        interface_name = interface["interface_name"]

        old_interface = previous_interfaces.get(
            interface_name
        )

        result = {
            "interface_name": interface_name,
            "interface_status": interface["status"],
            "measurement_status": "warming_up",
            "upload_mbps": None,
            "download_mbps": None,
            "bytes_sent_delta": None,
            "bytes_received_delta": None,
            "link_speed_mbps": interface.get(
                "link_speed_mbps"
            ),
        }

        # Interface is unavailable
        if interface["status"] != "up":

            result["measurement_status"] = (
                "unavailable"
            )

            results.append(result)
            continue

        # New or previously inactive interface
        if (
            old_interface is None
            or old_interface["status"] != "up"
        ):

            results.append(result)
            continue

        bytes_sent_delta = (
            interface["bytes_sent"]
            - old_interface["bytes_sent"]
        )

        bytes_received_delta = (
            interface["bytes_received"]
            - old_interface["bytes_received"]
        )

        # Detect counter resets
        if (
            bytes_sent_delta < 0
            or bytes_received_delta < 0
        ):

            result["measurement_status"] = (
                "counter_reset"
            )

            results.append(result)
            continue

        upload_mbps = (
            bytes_sent_delta * 8
        ) / (elapsed * 1_000_000)

        download_mbps = (
            bytes_received_delta * 8
        ) / (elapsed * 1_000_000)

        result.update({
            "measurement_status": "ready",

            "upload_mbps": round(
                upload_mbps, 6
            ),

            "download_mbps": round(
                download_mbps, 6
            ),

            "bytes_sent_delta": bytes_sent_delta,

            "bytes_received_delta": (
                bytes_received_delta
            ),
        })

        results.append(result)

    return {
        "source": "local_os_counters",

        "timestamp": current["timestamp"],

        "sample_interval_seconds": round(
            elapsed, 6
        ),

        "total_interfaces": len(results),

        "measured_interfaces": sum(
            interface["measurement_status"] == "ready"
            for interface in results
        ),

        "interfaces": results,
    }


def sample_bandwidth() -> dict:

    previous = collect_traffic()

    sleep(1)

    current = collect_traffic()

    return calculate_bandwidth(
        previous,
        current,
    )