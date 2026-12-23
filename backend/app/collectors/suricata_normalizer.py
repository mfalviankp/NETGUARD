import argparse
import ipaddress
import json

from collections import Counter
from datetime import datetime, timezone
from typing import Literal

from pydantic import ValidationError

from app.collectors.suricata_eve import collect_eve_alerts
from app.schemas.security_event import SecurityEventCreate


SEVERITY_MAP = {
    1: "high",
    2: "medium",
    3: "low",
    4: "info"
}


class NormalizationError(ValueError):
    pass


class NormalizedSuricataEvent(SecurityEventCreate):

    source: Literal[
        "suricata_eve_offline"
    ] = "suricata_eve_offline"

    status: Literal["new"] = "new"

    risk_score: None = None

    detected_at: datetime

    suricata_priority: int | None = None

    suricata_category: str | None = None

    suricata_action: str | None = None


def parse_timestamp(value):

    if not isinstance(value, str):

        raise NormalizationError(
            "invalid_timestamp"
        )

    try:

        timestamp = datetime.fromisoformat(value)

        if timestamp.tzinfo is None:

            raise NormalizationError(
                "invalid_timestamp"
            )

        return timestamp.astimezone(
            timezone.utc
        )

    except (ValueError, OverflowError) as exc:

        raise NormalizationError(
            "invalid_timestamp"
        ) from exc


def parse_ip(value, field):

    if (
        not isinstance(value, str)
        or "%" in value
    ):

        raise NormalizationError(
            f"invalid_{field}"
        )

    try:

        return str(
            ipaddress.ip_address(value)
        )

    except ValueError as exc:

        raise NormalizationError(
            f"invalid_{field}"
        ) from exc


def parse_port(value):

    if value is None:
        return None

    if (
        type(value) is not int
        or not 0 <= value <= 65535
    ):

        raise NormalizationError(
            "invalid_port"
        )

    return value


def optional_text(value, max_length=255):

    if not isinstance(value, str):
        return None

    value = value.strip()

    if not value:
        return None

    return value[:max_length]


def normalize_alert(event: dict) -> NormalizedSuricataEvent:

    if (
        not isinstance(event, dict)
        or event.get("event_type") != "alert"
    ):

        raise NormalizationError(
            "not_alert_event"
        )

    alert = event.get("alert")

    if not isinstance(alert, dict):

        raise NormalizationError(
            "invalid_alert"
        )

    signature_id = alert.get("signature_id")

    if (
        type(signature_id) is not int
        or not 1 <= signature_id <= 4294967295
    ):

        raise NormalizationError(
            "invalid_signature_id"
        )

    signature = alert.get("signature")

    if (
        not isinstance(signature, str)
        or not signature.strip()
        or len(signature.strip()) > 255
    ):

        raise NormalizationError(
            "invalid_signature"
        )

    signature = signature.strip()

    detected_at = parse_timestamp(
        event.get("timestamp")
    )

    source_ip = parse_ip(
        event.get("src_ip"),
        "source_ip"
    )

    destination_ip = parse_ip(
        event.get("dest_ip"),
        "destination_ip"
    )

    protocol = event.get("proto")

    if (
        not isinstance(protocol, str)
        or not protocol.strip()
        or not protocol.isascii()
        or len(protocol.strip()) > 20
    ):

        raise NormalizationError(
            "invalid_protocol"
        )

    protocol = protocol.strip().upper()

    source_port = None
    destination_port = None

    if protocol in {"TCP", "UDP", "SCTP"}:

        source_port = parse_port(
            event.get("src_port")
        )

        destination_port = parse_port(
            event.get("dest_port")
        )

    priority = alert.get("severity")

    if (
        type(priority) is not int
        or priority not in SEVERITY_MAP
    ):

        priority = None

    severity = SEVERITY_MAP.get(
        priority,
        "info"
    )

    category = optional_text(
        alert.get("category")
    )

    action = optional_text(
        alert.get("action"),
        max_length=50
    )

    try:

        return NormalizedSuricataEvent(
            title=signature,
            description=(
                "Suricata IDS alert from offline PCAP analysis."
            ),
            event_type="ids_alert",
            severity=severity,
            source_ip=source_ip,
            destination_ip=destination_ip,
            source_port=source_port,
            destination_port=destination_port,
            protocol=protocol,
            signature_id=signature_id,
            signature=signature,
            detected_at=detected_at,
            suricata_priority=priority,
            suricata_category=category,
            suricata_action=action
        )

    except ValidationError as exc:

        raise NormalizationError(
            "invalid_schema"
        ) from exc


def normalize_alerts(alerts: list[dict]) -> dict:

    normalized = []

    rejection_counts = Counter()

    for alert in alerts:

        try:

            normalized.append(
                normalize_alert(alert)
            )

        except NormalizationError as exc:

            rejection_counts[str(exc)] += 1

    return {
        "source": "suricata_eve_offline",
        "input_alerts": len(alerts),
        "normalized_count": len(normalized),
        "rejected_count": sum(
            rejection_counts.values()
        ),
        "rejection_counts": dict(
            rejection_counts
        ),
        "events": normalized
    }


def main():

    parser = argparse.ArgumentParser(
        description="NETGUARD Suricata Alert Normalizer"
    )

    parser.add_argument(
        "file",
        help="Path to an offline EVE JSON file"
    )

    args = parser.parse_args()

    collection = collect_eve_alerts(
        args.file
    )

    result = normalize_alerts(
        collection["alerts"]
    )

    summary = {
        key: value
        for key, value in result.items()
        if key != "events"
    }

    summary["preview"] = [
        event.model_dump(mode="json")
        for event in result["events"][:5]
    ]

    print(
        json.dumps(summary, indent=4)
    )


if __name__ == "__main__":
    main()
