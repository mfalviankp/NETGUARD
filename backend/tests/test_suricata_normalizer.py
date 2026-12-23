from datetime import datetime, timezone

import pytest

from app.collectors.suricata_normalizer import (
    NormalizationError,
    normalize_alert,
    normalize_alerts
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
            "signature": "NETGUARD LAB ICMP Test",
            "severity": 3,
            "action": "allowed",
            "category": ""
        }
    }


def test_normalize_icmp():

    event = create_event()

    event["src_port"] = 8
    event["dest_port"] = 0

    result = normalize_alert(event)

    assert result.event_type == "ids_alert"
    assert result.severity == "low"

    assert str(result.source_ip) == "192.168.50.20"
    assert str(result.destination_ip) == "192.168.50.10"

    assert result.source_port is None
    assert result.destination_port is None

    assert result.signature_id == 1000101

    assert result.source == "suricata_eve_offline"
    assert result.status == "new"
    assert result.risk_score is None

    assert result.detected_at == datetime(
        2025, 10, 9, 8, 53, 20,
        tzinfo=timezone.utc
    )


def test_normalize_ipv6_tcp():

    event = create_event()

    event["src_ip"] = "2001:db8::1"
    event["dest_ip"] = "2001:db8::2"
    event["proto"] = "tcp"
    event["src_port"] = 49152
    event["dest_port"] = 443

    result = normalize_alert(event)

    assert str(result.source_ip) == "2001:db8::1"
    assert str(result.destination_ip) == "2001:db8::2"

    assert result.protocol == "TCP"
    assert result.source_port == 49152
    assert result.destination_port == 443


@pytest.mark.parametrize(
    "priority,expected",
    [
        (1, "high"),
        (2, "medium"),
        (3, "low"),
        (4, "info"),
        (None, "info"),
        (99, "info"),
        (True, "info")
    ]
)
def test_severity_mapping(priority, expected):

    event = create_event()

    event["alert"]["severity"] = priority

    result = normalize_alert(event)

    assert result.severity == expected


@pytest.mark.parametrize(
    "timestamp",
    [
        "invalid timestamp",
        "2025-10-09T15:53:20"
    ]
)
def test_invalid_timestamp(timestamp):

    event = create_event()

    event["timestamp"] = timestamp

    with pytest.raises(
        NormalizationError,
        match="invalid_timestamp"
    ):

        normalize_alert(event)


@pytest.mark.parametrize(
    "field,value,error",
    [
        ("src_ip", "invalid", "invalid_source_ip"),
        ("dest_ip", "999.1.1.1", "invalid_destination_ip"),
        ("proto", "", "invalid_protocol"),
        ("event_type", "flow", "not_alert_event")
    ]
)
def test_invalid_fields(field, value, error):

    event = create_event()

    event[field] = value

    with pytest.raises(
        NormalizationError,
        match=error
    ):

        normalize_alert(event)


@pytest.mark.parametrize(
    "field,value",
    [
        ("signature_id", 0),
        ("signature", "")
    ]
)
def test_invalid_signature(field, value):

    event = create_event()

    event["alert"][field] = value

    with pytest.raises(NormalizationError):

        normalize_alert(event)


@pytest.mark.parametrize(
    "port",
    [-1, 65536, "443"]
)
def test_invalid_port(port):

    event = create_event()

    event["proto"] = "TCP"
    event["dest_port"] = port

    with pytest.raises(
        NormalizationError,
        match="invalid_port"
    ):

        normalize_alert(event)


def test_batch_normalization():

    valid = create_event()

    invalid = create_event()

    invalid["src_ip"] = "invalid"

    result = normalize_alerts(
        [valid, invalid]
    )

    assert result["input_alerts"] == 2
    assert result["normalized_count"] == 1
    assert result["rejected_count"] == 1

    assert result["rejection_counts"] == {
        "invalid_source_ip": 1
    }
