from datetime import (
    datetime,
    timedelta,
    timezone
)

from types import SimpleNamespace

import pytest

from app.detection.traffic_features import (
    extract_flow_features
)

START = datetime(
    2026, 12, 12, 5, 0, 0,
    tzinfo=timezone.utc
)

def create_flow(**changes):

    values = {
        "source": "synthetic_pcap",
        "source_ip": "192.168.50.20",
        "destination_ip": "192.168.50.10",
        "destination_port": 443,
        "protocol": "TCP",
        "bytes_count": 1000,
        "packets_count": 10,
        "started_at": START
    }

    values.update(changes)

    return SimpleNamespace(**values)

def extract(flows):

    return extract_flow_features(
        flows,
        source="synthetic_pcap"
    )

def test_same_window_aggregation():

    result = extract([
        create_flow(),

        create_flow(
            protocol="UDP",
            destination_port=53,
            bytes_count=500,
            packets_count=5
        )
    ])

    assert result["window_count"] == 1

    assert result["processed_flows"] == 2

    window = result["windows"][0]

    assert window.flow_count == 2
    assert window.total_bytes == 1500
    assert window.total_packets == 15

    assert window.unique_destinations == 1

    assert window.unique_destination_ports == 2

    assert window.protocol_counts == {
        "TCP": 1,
        "UDP": 1
    }

def test_separate_source_ips():

    result = extract([
        create_flow(),

        create_flow(
            source_ip="192.168.50.30"
        )
    ])

    assert result["window_count"] == 2

def test_window_boundary():

    result = extract([
        create_flow(
            started_at=START + timedelta(
                seconds=59
            )
        ),

        create_flow(
            started_at=START + timedelta(
                seconds=60
            )
        )
    ])

    assert result["window_count"] == 2

def test_timestamp_normalization():

    local_time = START.astimezone(
        timezone(timedelta(hours=7))
    )

    naive_time = START.replace(
        tzinfo=None
    )

    result = extract([
        create_flow(
            started_at=local_time
        ),

        create_flow(
            started_at=naive_time
        )
    ])

    assert result["window_count"] == 1

    assert result["windows"][0].window_start == START

def test_lab_scope():

    result = extract([
        create_flow(
            source_ip="192.0.2.10"
        ),

        create_flow(
            destination_ip="203.0.113.50"
        )
    ])

    assert result["ignored_outside_lab"] == 1

    assert result["processed_flows"] == 1

def test_dataset_isolation():

    result = extract([
        create_flow(),

        create_flow(
            source="manual_test"
        )
    ])

    assert result["ignored_other_source"] == 1

    assert result["processed_flows"] == 1

def test_icmp_without_ports():

    result = extract([
        create_flow(
            protocol="ICMP",
            destination_port=8
        )
    ])

    window = result["windows"][0]

    assert window.unique_destination_ports == 0

    assert window.protocol_counts == {
        "ICMP": 1
    }

@pytest.mark.parametrize(
    "field,value",
    [
        ("source_ip", "invalid"),
        ("destination_ip", "invalid"),
        ("bytes_count", -1),
        ("packets_count", True),
        ("destination_port", 65536)
    ]
)
def test_invalid_flow(field, value):

    result = extract([
        create_flow(
            **{field: value}
        )
    ])

    assert result["invalid_flows"] == 1

    assert result["processed_flows"] == 0

    assert result["windows"] == []

def test_empty_dataset():

    result = extract([])

    assert result["window_count"] == 0

    assert result["processed_flows"] == 0

@pytest.mark.parametrize(
    "options",
    [
        {"source": "unknown"},
        {
            "source": "synthetic_pcap",
            "window_seconds": 0
        },
        {
            "source": "synthetic_pcap",
            "window_seconds": 86401
        }
    ]
)
def test_invalid_configuration(options):

    with pytest.raises(ValueError):

        extract_flow_features(
            [],
            **options
        )
