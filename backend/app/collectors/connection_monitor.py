import socket

from datetime import datetime, timezone

import psutil


def parse_address(address):

    if not address:
        return None, None

    return str(address[0]), int(address[1])


def collect_connections() -> dict:

    raw_connections = psutil.net_connections(
        kind="inet"
    )

    connections = []

    for connection in raw_connections:

        # Identify address family
        if connection.family == socket.AF_INET:
            family = "IPv4"

        elif connection.family == socket.AF_INET6:
            family = "IPv6"

        else:
            continue

        # Identify transport protocol
        if connection.type == socket.SOCK_STREAM:
            protocol = "TCP"

        elif connection.type == socket.SOCK_DGRAM:
            protocol = "UDP"

        else:
            continue

        local_ip, local_port = parse_address(
            connection.laddr
        )

        remote_ip, remote_port = parse_address(
            connection.raddr
        )

        connection_data = {
            "protocol": protocol,

            "family": family,

            "local_ip": local_ip,

            "local_port": local_port,

            "remote_ip": remote_ip,

            "remote_port": remote_port,

            "status": (
                str(connection.status)
                if protocol == "TCP"
                else "NONE"
            ),

            "pid": connection.pid,
        }

        connections.append(connection_data)

    connections.sort(
        key=lambda item: (
            item["protocol"],
            item["family"],
            item["local_ip"] or "",
            item["local_port"] or 0,
            item["remote_ip"] or "",
            item["remote_port"] or 0,
            item["pid"] or 0,
        )
    )

    protocol_counts = {
        "TCP": 0,
        "UDP": 0,
    }

    status_counts = {}

    for connection in connections:

        protocol_counts[connection["protocol"]] += 1

        status = connection["status"]

        status_counts[status] = (
            status_counts.get(status, 0) + 1
        )

    return {
        "source": "local_os_sockets",

        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),

        "total_connections": len(connections),

        "protocol_counts": protocol_counts,

        "status_counts": status_counts,

        "connections": connections,
    }