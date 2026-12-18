import argparse
import ipaddress
import json

from datetime import datetime, timezone
from pathlib import Path

from scapy.all import (
    IP,
    TCP,
    UDP,
    ICMP,
    PcapReader,
)


LAB_NETWORK = ipaddress.ip_network(
    "192.168.50.0/24"
)

MAX_FILE_SIZE = 32 * 1024 * 1024

MAX_PACKETS = 50_000

FLOW_TIMEOUT = 30.0


def is_lab_host(address: str) -> bool:

    ip = ipaddress.ip_address(address)

    return (
        ip in LAB_NETWORK
        and ip != LAB_NETWORK.network_address
        and ip != LAB_NETWORK.broadcast_address
    )


def extract_packet(packet) -> dict | None:

    if IP not in packet:
        return None

    ip = packet[IP]

    if not (
        is_lab_host(ip.src)
        and is_lab_host(ip.dst)
    ):
        return None

    # Ignore fragmented IPv4 packets
    if int(ip.frag) != 0 or int(ip.flags) & 1:
        return None

    transport = ip.payload

    if ip.proto == 6 and isinstance(transport, TCP):

        protocol = "TCP"
        source_port = int(transport.sport)
        destination_port = int(transport.dport)

    elif ip.proto == 17 and isinstance(transport, UDP):

        protocol = "UDP"
        source_port = int(transport.sport)
        destination_port = int(transport.dport)

    elif ip.proto == 1 and isinstance(transport, ICMP):

        protocol = "ICMP"
        source_port = None
        destination_port = None

    else:

        return None

    if ip.len is None:
        return None

    byte_count = int(ip.len)

    if byte_count < 20:
        return None

    if byte_count > len(bytes(ip)):
        return None

    return {
        "source_ip": str(ip.src),
        "destination_ip": str(ip.dst),
        "source_port": source_port,
        "destination_port": destination_port,
        "protocol": protocol,
        "bytes_count": byte_count,
        "timestamp": float(packet.time),
    }


def aggregate_flows(
    packets: list[dict],
    source: str,
) -> list[dict]:

    active_flows = {}

    flows = []

    for packet in sorted(
        packets,
        key=lambda item: item["timestamp"],
    ):

        key = (
            packet["source_ip"],
            packet["destination_ip"],
            packet["source_port"],
            packet["destination_port"],
            packet["protocol"],
        )

        timestamp = packet["timestamp"]

        flow = active_flows.get(key)

        # Start a new flow if no previous flow exists
        # or the inactivity timeout has expired.
        if (
            flow is None
            or timestamp - flow["last_timestamp"] > FLOW_TIMEOUT
        ):

            flow = {
                "source_ip": packet["source_ip"],
                "destination_ip": packet["destination_ip"],
                "source_port": packet["source_port"],
                "destination_port": packet["destination_port"],
                "protocol": packet["protocol"],
                "bytes_count": 0,
                "packets_count": 0,
                "first_timestamp": timestamp,
                "last_timestamp": timestamp,
                "source": source,
            }

            active_flows[key] = flow

            flows.append(flow)

        flow["bytes_count"] += packet["bytes_count"]

        flow["packets_count"] += 1

        flow["last_timestamp"] = timestamp

    results = []

    for flow in flows:

        started_at = datetime.fromtimestamp(
            flow["first_timestamp"],
            tz=timezone.utc,
        )

        ended_at = datetime.fromtimestamp(
            flow["last_timestamp"],
            tz=timezone.utc,
        )

        duration = (
            flow["last_timestamp"]
            - flow["first_timestamp"]
        )

        throughput = None

        if duration > 0:

            throughput = round(
                flow["bytes_count"] * 8
                / (duration * 1_000_000),
                6,
            )

        results.append({
            "source_ip": flow["source_ip"],
            "destination_ip": flow["destination_ip"],
            "source_port": flow["source_port"],
            "destination_port": flow["destination_port"],
            "protocol": flow["protocol"],
            "bytes_count": flow["bytes_count"],
            "packets_count": flow["packets_count"],
            "started_at": started_at.isoformat(),
            "ended_at": ended_at.isoformat(),
            "duration_seconds": round(duration, 6),
            "throughput_mbps": throughput,
            "source": flow["source"],
        })

    return results


def collect_pcap(
    file_path: str | Path,
    synthetic: bool = False,
) -> dict:

    path = Path(file_path)

    if not path.is_file():

        raise ValueError(
            "PCAP file not found"
        )

    if path.suffix.lower() not in {
        ".pcap",
        ".pcapng",
    }:

        raise ValueError(
            "Unsupported capture file extension"
        )

    if path.stat().st_size > MAX_FILE_SIZE:

        raise ValueError(
            "Capture file exceeds the size limit"
        )

    packets = []

    total_packets = 0

    ignored_packets = 0

    with PcapReader(str(path)) as reader:

        for packet in reader:

            total_packets += 1

            if total_packets > MAX_PACKETS:

                raise ValueError(
                    "Capture exceeds the packet limit"
                )

            metadata = extract_packet(packet)

            if metadata is None:

                ignored_packets += 1

                continue

            packets.append(metadata)

    source = (
        "synthetic_pcap"
        if synthetic
        else "offline_lab_pcap"
    )

    flows = aggregate_flows(
        packets,
        source,
    )

    return {
        "source": source,
        "lab_network": str(LAB_NETWORK),
        "flow_timeout_seconds": FLOW_TIMEOUT,
        "total_packets": total_packets,
        "accepted_packets": len(packets),
        "ignored_packets": ignored_packets,
        "total_flows": len(flows),
        "total_bytes": sum(
            flow["bytes_count"]
            for flow in flows
        ),
        "flows": flows,
    }


def main():

    parser = argparse.ArgumentParser(
        description="NETGUARD Offline Lab Flow Collector"
    )

    parser.add_argument("file_path")

    parser.add_argument(
        "--synthetic",
        action="store_true",
    )

    parser.add_argument(
        "--limit",
        type=int,
        default=10,
    )

    args = parser.parse_args()

    if not 1 <= args.limit <= 100:

        parser.error(
            "Preview limit must be between 1 and 100"
        )

    result = collect_pcap(
        args.file_path,
        synthetic=args.synthetic,
    )

    result["flows"] = result["flows"][:args.limit]

    result["preview_count"] = len(
        result["flows"]
    )

    print(
        json.dumps(
            result,
            indent=4,
        )
    )


if __name__ == "__main__":
    main()
