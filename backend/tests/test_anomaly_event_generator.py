from dataclasses import replace

from datetime import (
    datetime,
    timedelta,
    timezone
)

import pytest

from app.detection.traffic_features import (
    TrafficFeatureWindow
)

from app.detection.behavioral_profile import (
    build_behavioral_profiles
)

from app.detection.anomaly_detector import (
    evaluate_window
)

from app.detection.anomaly_event_generator import (
    generate_anomaly_event,
    generate_anomaly_events
)


START = datetime(
    2026, 12, 25, 5, 0, 0,
    tzinfo=timezone.utc
)


def create_window(
    index,
    source="synthetic_pcap",
    source_ip="192.168.50.20",
    **changes
):

    start = START + timedelta(
        minutes=index
    )

    values = {

        "traffic_source": source,

        "source_ip": source_ip,

        "window_start": start,

        "window_end": start + timedelta(
            minutes=1
        ),

        "flow_count": 10,

        "total_bytes": 10000,

        "total_packets": 100,

        "unique_destinations": 2,

        "unique_destination_ports": 3,

        "protocol_counts": {
            "TCP": 10
        }
    }

    values.update(changes)

    return TrafficFeatureWindow(
        **values
    )


def create_detection(
    index=10,
    *,
    source="synthetic_pcap",
    source_ip="192.168.50.20",
    anomalous=True
):

    history = [
        create_window(
            number,
            source=source,
            source_ip=source_ip
        )

        for number in range(10)
    ]

    profiles = build_behavioral_profiles(
        history,

        reference_cutoff=START + timedelta(
            minutes=10
        )
    )

    profile = next(
        iter(profiles.values())
    )

    changes = {}

    if anomalous:

        changes = {
            "flow_count": 100,
            "total_bytes": 200000,
            "total_packets": 1200,
            "unique_destinations": 20,
            "unique_destination_ports": 35,
            "protocol_counts": {
                "TCP": 100
            }
        }

    window = create_window(
        index,
        source=source,
        source_ip=source_ip,
        **changes
    )

    return evaluate_window(
        window,
        profile
    )


def test_grouped_anomaly_event():

    detection = create_detection()

    event = generate_anomaly_event(
        detection
    )

    assert event.event_type == "behavioral_anomaly"

    assert len(event.findings) == 5

    assert event.source == "behavioral_anomaly_offline"

    assert event.severity == "low"

    assert event.status == "new"

    assert event.risk_score is None

    assert event.signature_id is None

    assert event.destination_ip is None

    assert event.protocol is None


def test_normal_window_skipped():

    event = generate_anomaly_event(
        create_detection(
            anomalous=False
        )
    )

    assert event is None


def test_missing_baseline_skipped():

    detection = evaluate_window(
        create_window(10),
        None
    )

    assert generate_anomaly_event(
        detection
    ) is None


def test_deterministic_fingerprint():

    first = generate_anomaly_event(
        create_detection()
    )

    second = generate_anomaly_event(
        create_detection()
    )

    assert first.fingerprint == second.fingerprint

    assert len(first.fingerprint) == 64


@pytest.mark.parametrize(
    "changes",
    [
        {"source": "manual_test"},
        {"source_ip": "192.168.50.30"},
        {"index": 11}
    ]
)
def test_distinct_fingerprints(changes):

    original = generate_anomaly_event(
        create_detection()
    )

    changed = generate_anomaly_event(
        create_detection(**changes)
    )

    assert original.fingerprint != changed.fingerprint


def test_preserves_observation_time():

    event = generate_anomaly_event(
        create_detection()
    )

    assert event.window_start == (
        START + timedelta(minutes=10)
    )

    assert event.detected_at == (
        START + timedelta(minutes=11)
    )

    assert event.detected_at == event.window_end


def test_batch_generation():

    anomaly = create_detection()

    normal = create_detection(
        anomalous=False
    )

    insufficient = evaluate_window(
        create_window(10),
        None
    )

    result = generate_anomaly_events([
        anomaly,
        anomaly,
        normal,
        insufficient
    ])

    assert result["input_windows"] == 4

    assert result["generated_count"] == 1

    assert result["duplicate_count"] == 1

    assert result["skipped_normal"] == 1

    assert result["skipped_insufficient"] == 1

    assert len(result["events"]) == 1


@pytest.mark.parametrize(
    "changes",
    [
        {
            "source_ip":
                "192.0.2.20"
        },

        {
            "traffic_source":
                "unknown_source"
        }
    ]
)
def test_invalid_scope(changes):

    detection = replace(
        create_detection(),
        **changes
    )

    with pytest.raises(ValueError):

        generate_anomaly_event(
            detection
        )


def test_inconsistent_anomaly_rejected():

    detection = replace(
        create_detection(
            anomalous=False
        ),
        status="anomalous"
    )

    with pytest.raises(
        ValueError,
        match="Anomalous window has no findings"
    ):

        generate_anomaly_event(
            detection
        )
