from collections import Counter


TCP_SERVICES = {
    21: "FTP",
    22: "SSH",
    23: "TELNET",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    465: "SMTPS",
    587: "SMTP_SUBMISSION",
    993: "IMAPS",
    995: "POP3S",
    3389: "RDP",
}


UDP_SERVICES = {
    53: "DNS",
    67: "DHCP",
    68: "DHCP",
    123: "NTP",
    161: "SNMP",
    443: "HTTPS",
    3389: "RDP",
}


SERVICE_MAP = {
    "TCP": TCP_SERVICES,
    "UDP": UDP_SERVICES,
}


def classify_connection(connection: dict) -> dict:

    protocol = connection.get("protocol", "").upper()

    local_port = connection.get("local_port")

    remote_port = connection.get("remote_port")

    services = SERVICE_MAP.get(protocol, {})

    local_service = services.get(local_port)

    remote_service = services.get(remote_port)

    result = {
        **connection,
        "service": "UNKNOWN",
        "classification_method": "port_based",
        "classification_status": "unknown",
        "matched_endpoint": None,
    }

    if (
        local_service
        and remote_service
        and local_service != remote_service
    ):

        result.update({
            "service": "AMBIGUOUS",
            "classification_status": "ambiguous",
        })

        return result

    if local_service and remote_service:

        result.update({
            "service": local_service,
            "classification_status": "port_hint",
            "matched_endpoint": "both",
        })

        return result

    if remote_service:

        result.update({
            "service": remote_service,
            "classification_status": "port_hint",
            "matched_endpoint": "remote",
        })

        return result

    if local_service:

        result.update({
            "service": local_service,
            "classification_status": "port_hint",
            "matched_endpoint": "local",
        })

    return result


def classify_snapshot(snapshot: dict) -> dict:

    connections = [
        classify_connection(connection)
        for connection in snapshot["connections"]
    ]

    service_counts = Counter(
        connection["service"]
        for connection in connections
    )

    classification_counts = Counter(
        connection["classification_status"]
        for connection in connections
    )

    return {
        **snapshot,

        "classification_method": "port_based",

        "service_counts": dict(
            sorted(service_counts.items())
        ),

        "classification_counts": {
            "port_hint": classification_counts["port_hint"],

            "ambiguous": classification_counts["ambiguous"],

            "unknown": classification_counts["unknown"],
        },

        "connections": connections,
    }