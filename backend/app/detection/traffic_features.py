import argparse
import ipaddress
import json

from collections import Counter
from dataclasses import asdict, dataclass, field

from datetime import datetime, timedelta, timezone

LAB_NETWORK = ipaddress.ip_network(
    "192.168.50.0/24"
)

ALLOWED_SOURCES = {
    "manual_test",
    "synthetic_pcap"
}

DEFAULT_WINDOW_SECONDS = 60

MAX_QUERY_FLOWS = 10000

EPOCH = datetime(
    1970, 1, 1,
    tzinfo=timezone.utc
)

@dataclass(frozen=True)
class TrafficFeatureWindow:

    traffic_source: str

    source_ip: str

    window_start: datetime

    window_end: datetime

    flow_count: int

    total_bytes: int

    total_packets: int

    unique_destinations: int

    unique_destination_ports: int

    protocol_counts: dict[str, int]

@dataclass
class WindowAccumulator:

    flow_count: int = 0

    total_bytes: int = 0

    total_packets: int = 0

    destinations: set[str] = field(
        default_factory=set
    )

    destination_ports: set[int] = field(
        default_factory=set
    )

    protocols: Counter = field(
        default_factory=Counter
    )

def parse_ip(value):

    if (
        not isinstance(value, str)
        or "%" in value
    ):

        raise ValueError("Invalid IP address")

    return ipaddress.ip_address(value)

def validate_count(value):

    if (
        type(value) is not int
        or value < 0
    ):

        raise ValueError(
            "Invalid traffic counter"
        )

    return value

def normalize_timestamp(value):

    if not isinstance(value, datetime):

        raise ValueError(
            "Invalid timestamp"
        )

    if value.tzinfo is None:

        return value.replace(
            tzinfo=timezone.utc
        )

    return value.astimezone(
        timezone.utc
    )

def get_window_start(
    timestamp: datetime,
    window_seconds: int
):

    utc_time = normalize_timestamp(
        timestamp
    )

    duration = timedelta(
        seconds=window_seconds
    )

    index = (
        utc_time - EPOCH
    ) // duration

    return EPOCH + index * duration

def extract_flow_features(
    flows,
    *,
    source: str,
    window_seconds: int = DEFAULT_WINDOW_SECONDS
) -> dict:

    if source not in ALLOWED_SOURCES:

        raise ValueError(
            "Unsupported offline traffic source"
        )

    if (
        type(window_seconds) is not int
        or not 1 <= window_seconds <= 86400
    ):

        raise ValueError(
            "Invalid window size"
        )

    windows = {}

    input_flows = 0

    processed_flows = 0

    ignored_other_source = 0

    ignored_outside_lab = 0

    invalid_flows = 0

    for flow in flows:

        input_flows += 1

        if flow.source != source:

            ignored_other_source += 1

            continue

        try:

            source_ip = parse_ip(
                flow.source_ip
            )

            if source_ip not in LAB_NETWORK:

                ignored_outside_lab += 1

                continue

            destination_ip = parse_ip(
                flow.destination_ip
            )

            bytes_count = validate_count(
                flow.bytes_count
            )

            packets_count = validate_count(
                flow.packets_count
            )

            if (
                not isinstance(flow.protocol, str)
                or not flow.protocol.strip()
            ):

                raise ValueError(
                    "Invalid protocol"
                )

            protocol = (
                flow.protocol.strip().upper()
            )

            destination_port = None

            if protocol in {
                "TCP",
                "UDP",
                "SCTP"
            }:

                port = flow.destination_port

                if port is not None:

                    if (
                        type(port) is not int
                        or not 0 <= port <= 65535
                    ):

                        raise ValueError(
                            "Invalid destination port"
                        )

                    destination_port = port

            window_start = get_window_start(
                flow.started_at,
                window_seconds
            )

        except (
            ValueError,
            TypeError,
            OverflowError
        ):

            invalid_flows += 1

            continue

        key = (
            str(source_ip),
            window_start
        )

        accumulator = windows.setdefault(
            key,
            WindowAccumulator()
        )

        accumulator.flow_count += 1

        accumulator.total_bytes += bytes_count

        accumulator.total_packets += packets_count

        accumulator.destinations.add(
            str(destination_ip)
        )

        accumulator.protocols[protocol] += 1

        if destination_port is not None:

            accumulator.destination_ports.add(
                destination_port
            )

        processed_flows += 1

    features = []

    for key, accumulator in sorted(
        windows.items()
    ):

        source_ip, window_start = key

        features.append(
            TrafficFeatureWindow(
                traffic_source=source,
                source_ip=source_ip,

                window_start=window_start,

                window_end=(
                    window_start
                    + timedelta(
                        seconds=window_seconds
                    )
                ),

                flow_count=accumulator.flow_count,

                total_bytes=accumulator.total_bytes,

                total_packets=accumulator.total_packets,

                unique_destinations=len(
                    accumulator.destinations
                ),

                unique_destination_ports=len(
                    accumulator.destination_ports
                ),

                protocol_counts=dict(
                    accumulator.protocols
                )
            )
        )

    return {
        "source": source,
        "window_seconds": window_seconds,

        "aggregation_basis":
            "flow_started_at_utc",

        "input_flows": input_flows,

        "processed_flows": processed_flows,

        "ignored_other_source":
            ignored_other_source,

        "ignored_outside_lab":
            ignored_outside_lab,

        "invalid_flows": invalid_flows,

        "window_count": len(features),

        "windows": features
    }

def main():

    from sqlalchemy import select

    from app.database.session import (
        DATABASE_PATH,
        SessionLocal
    )

    from app.models.traffic_flow import (
        TrafficFlow
    )

    parser = argparse.ArgumentParser(
        description="NETGUARD Traffic Feature Extractor"
    )

    parser.add_argument(
        "--source",
        required=True,
        choices=sorted(ALLOWED_SOURCES)
    )

    parser.add_argument(
        "--window-seconds",
        type=int,
        default=DEFAULT_WINDOW_SECONDS
    )

    args = parser.parse_args()

    if not DATABASE_PATH.is_file():

        raise SystemExit(
            "NETGUARD database not found"
        )

    with SessionLocal() as db:

        flows = db.scalars(
            select(TrafficFlow)
            .where(
                TrafficFlow.source == args.source
            )
            .order_by(
                TrafficFlow.started_at,
                TrafficFlow.id
            )
            .limit(MAX_QUERY_FLOWS + 1)
        ).all()

        if len(flows) > MAX_QUERY_FLOWS:

            raise SystemExit(
                "Dataset exceeds the offline query limit"
            )

        result = extract_flow_features(
            flows,
            source=args.source,
            window_seconds=args.window_seconds
        )

    summary = {
        key: value
        for key, value in result.items()
        if key != "windows"
    }

    summary["preview"] = [
        asdict(window)
        for window in result["windows"][:10]
    ]

    print(
        json.dumps(
            summary,
            indent=4,
            default=lambda value: value.isoformat()
        )
    )

if __name__ == "__main__":

    main()
