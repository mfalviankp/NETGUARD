import argparse
import ipaddress
import json

from collections import Counter
from typing import Literal

from app.collectors.suricata_eve import collect_eve_alerts

from app.collectors.suricata_normalizer import (
    NormalizedSuricataEvent,
    normalize_alerts
)


LAB_NETWORK = ipaddress.ip_network(
    "192.168.50.0/24"
)

LAB_SIGNATURE_ID = 1000101

LAB_SIGNATURE = "NETGUARD LAB ICMP Echo Request"


CATEGORY_MAP = {

    "network-scan": "network_scan",
    "detection of a network scan": "network_scan",

    "web-application-attack": "web_application_attack",
    "web application attack": "web_application_attack",

    "trojan-activity": "malware_activity",
    "a network trojan was detected": "malware_activity",

    "attempted-dos": "denial_of_service",
    "successful-dos": "denial_of_service",
    "denial-of-service": "denial_of_service",
    "attempted denial of service": "denial_of_service",
    "denial of service": "denial_of_service",
    "detection of a denial of service attack": "denial_of_service",

    "domain-c2": "command_and_control",
    "domain observed used for c2 detected": "command_and_control",

    "suspicious-login": "suspicious_authentication",
    "an attempted login using a suspicious username was detected":
        "suspicious_authentication",

    "bad-unknown": "suspicious_traffic",
    "potentially bad traffic": "suspicious_traffic",

    "not-suspicious": "informational_activity",
    "not suspicious traffic": "informational_activity"
}


class ClassifiedSuricataEvent(NormalizedSuricataEvent):

    classification_method: Literal[
        "local_signature",
        "suricata_category",
        "fallback"
    ]

    classification_status: Literal[
        "test",
        "classified",
        "unclassified"
    ]


def is_lab_validation(
    event: NormalizedSuricataEvent
) -> bool:

    return (
        event.signature_id == LAB_SIGNATURE_ID
        and event.signature == LAB_SIGNATURE
        and event.protocol == "ICMP"
        and event.source_ip is not None
        and event.destination_ip is not None
        and event.source_ip in LAB_NETWORK
        and event.destination_ip in LAB_NETWORK
    )


def classify_event(
    event: NormalizedSuricataEvent
) -> ClassifiedSuricataEvent:

    data = event.model_dump()

    if is_lab_validation(event):

        data.update({
            "event_type": "lab_validation",
            "classification_method": "local_signature",
            "classification_status": "test",
            "description": (
                "Authorized lab validation signature. "
                "Not evidence of a confirmed attack."
            )
        })

    else:

        category = " ".join(
            (event.suricata_category or "")
            .casefold()
            .split()
        )

        event_type = CATEGORY_MAP.get(category)

        if event_type:

            data.update({
                "event_type": event_type,
                "classification_method": "suricata_category",
                "classification_status": "classified",
                "description": (
                    "Alert classified using Suricata rule "
                    "category. Compromise is not confirmed."
                )
            })

        else:

            data.update({
                "event_type": "unclassified_ids_alert",
                "classification_method": "fallback",
                "classification_status": "unclassified",
                "description": (
                    "IDS alert requires further analyst review."
                )
            })

    return ClassifiedSuricataEvent.model_validate(
        data
    )


def classify_alerts(
    events: list[NormalizedSuricataEvent]
) -> dict:

    classified = [
        classify_event(event)
        for event in events
    ]

    event_type_counts = Counter(
        event.event_type
        for event in classified
    )

    status_counts = Counter(
        event.classification_status
        for event in classified
    )

    return {
        "source": "suricata_eve_offline",
        "total_events": len(classified),
        "classified_count": status_counts["classified"],
        "lab_event_count": status_counts["test"],
        "unclassified_count": status_counts["unclassified"],
        "event_type_counts": dict(event_type_counts),
        "events": classified
    }


def main():

    parser = argparse.ArgumentParser(
        description="NETGUARD Suricata Threat Classifier"
    )

    parser.add_argument(
        "file",
        help="Path to offline EVE JSON file"
    )

    args = parser.parse_args()

    collection = collect_eve_alerts(
        args.file
    )

    normalization = normalize_alerts(
        collection["alerts"]
    )

    result = classify_alerts(
        normalization["events"]
    )

    summary = {
        key: value
        for key, value in result.items()
        if key != "events"
    }

    summary["rejected_alerts"] = normalization[
        "rejected_count"
    ]

    summary["preview"] = [
        event.model_dump(mode="json")
        for event in result["events"][:5]
    ]

    print(
        json.dumps(summary, indent=4)
    )


if __name__ == "__main__":

    main()
