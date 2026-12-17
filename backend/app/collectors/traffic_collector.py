from datetime import datetime, timezone
from time import monotonic

import psutil


class TrafficCollector:

    def collect(self) -> dict:

        counters = psutil.net_io_counters(
            pernic=True,
            nowrap=False,
        ) or {}

        interface_stats = psutil.net_if_stats()

        timestamp = datetime.now(
            timezone.utc
        ).isoformat()

        sampled_at = monotonic()

        interfaces = []

        for interface_name, traffic in sorted(
            counters.items()
        ):

            stats = interface_stats.get(
                interface_name
            )

            if stats is None:
                status = "unknown"

            elif stats.isup:
                status = "up"

            else:
                status = "down"

            interface_data = {
                "interface_name": interface_name,

                "status": status,

                "bytes_sent": traffic.bytes_sent,

                "bytes_received": traffic.bytes_recv,

                "packets_sent": traffic.packets_sent,

                "packets_received": traffic.packets_recv,

                "errors_in": traffic.errin,

                "errors_out": traffic.errout,

                "drops_in": traffic.dropin,

                "drops_out": traffic.dropout,

                "link_speed_mbps": (
                    stats.speed
                    if stats and stats.speed > 0
                    else None
                ),

                "mtu": (
                    stats.mtu
                    if stats
                    else None
                ),
            }

            interfaces.append(interface_data)

        return {
            "source": "local_os_counters",

            "timestamp": timestamp,

            "sampled_at": sampled_at,

            "total_interfaces": len(interfaces),

            "active_interfaces": sum(
                interface["status"] == "up"
                for interface in interfaces
            ),

            "interfaces": interfaces,
        }


traffic_collector = TrafficCollector()


def collect_traffic() -> dict:

    return traffic_collector.collect()