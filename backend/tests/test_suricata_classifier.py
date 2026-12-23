import pytest

from app.collectors.suricata_normalizer import (
    normalize_alert
)

from app.collectors.suricata_classifier import (
    classify_event,
    classify_alerts
)


def create_event():

    return {
        "timestamp": "2025-10-09T15:53:20+0700",
        "event_type": "alert",
        "src_ip": "192.168.50.20",
        "dest_ip": "192.168.50.10",
        "proto": "ICMP",
        "alert": {
            "signature_id": 1000101,
            "signature": "NETGUARD LAB ICMP Echo Request",
            "severity": 3,
            "action": "allowed",
            "category": ""
        }
    }


def create_category_event(category):

    event = create_event()

    event["alert"]["signature_id"] = 1000200

    event["alert"]["signature"] = "Synthetic IDS category test"

    event["alert"]["category"] = category

    return normalize_alert(event)


def test_lab_validation():

    original = normalize_alert(
        create_event()
    )

    result = classify_event(original)

    assert result.event_type == "lab_validation"

    assert result.classification_method == "local_signature"

    assert result.classification_status == "test"

    assert result.severity == "low"
    assert result.risk_score is None

    assert original.event_type == "ids_alert"


@pytest.mark.parametrize(
    "category,expected",
    [
        (
            "Detection of a Network Scan",
            "network_scan"
        ),
        (
            "Web Application Attack",
            "web_application_attack"
        ),
        (
            "A Network Trojan was detected",
            "malware_activity"
        ),
        (
            "Attempted Denial of Service",
            "denial_of_service"
        ),
        (
            "Domain Observed Used for C2 Detected",
            "command_and_control"
        ),
        (
            "An attempted login using a suspicious username was detected",
            "suspicious_authentication"
        ),
        (
            "Not Suspicious Traffic",
            "informational_activity"
        ),
        (
            "Potentially Bad Traffic",
            "suspicious_traffic"
        )
    ]
)
def test_category_classification(category, expected):

    event = create_category_event(category)

    result = classify_event(event)

    assert result.event_type == expected

    assert result.classification_method == "suricata_category"

    assert result.classification_status == "classified"

    assert result.severity == event.severity

    assert result.risk_score is None


@pytest.mark.parametrize(
    "category",
    [
        None,
        "Unknown custom category",
        "Maybe a network scan"
    ]
)
def test_unknown_category(category):

    event = create_category_event(category)

    result = classify_event(event)

    assert result.event_type == "unclassified_ids_alert"

    assert result.classification_status == "unclassified"

    assert result.classification_method == "fallback"


@pytest.mark.parametrize(
    "field,value",
    [
        ("src_ip", "192.0.2.10"),
        ("dest_ip", "192.0.2.20"),
        ("proto", "TCP")
    ]
)
def test_lab_signature_scope(field, value):

    event = create_event()

    event[field] = value

    result = classify_event(
        normalize_alert(event)
    )

    assert result.event_type != "lab_validation"

    assert result.classification_status == "unclassified"


def test_batch_classification():

    events = [
        normalize_alert(create_event()),

        create_category_event(
            "Web Application Attack"
        ),

        create_category_event(
            "Unknown category"
        )
    ]

    result = classify_alerts(events)

    assert result["total_events"] == 3

    assert result["classified_count"] == 1
    assert result["lab_event_count"] == 1
    assert result["unclassified_count"] == 1

    assert result["event_type_counts"] == {
        "lab_validation": 1,
        "web_application_attack": 1,
        "unclassified_ids_alert": 1
    }
