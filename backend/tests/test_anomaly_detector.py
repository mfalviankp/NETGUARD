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
    evaluate_window,
    detect_windows
)


START = datetime(
    2026, 12, 25, 5, 0, 0,
    tzinfo=timezone.utc
)


def create_window(index, **changes):

    start = START + timedelta(
        minutes=index
    )

    values = {

        "traffic_source":
            "synthetic_pcap",

        "source_ip":
            "192.168.50.20",

        "window_start": start,

        "window_end":
            start + timedelta(minutes=1),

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


def create_profiles(samples=10):

    history = [
        create_window(index)
        for index in range(samples)
    ]

    return build_behavioral_profiles(
        history,

        reference_cutoff=START + timedelta(
            minutes=samples
        )
    )


def create_profile(samples=10):

    return next(
        iter(
            create_profiles(samples).values()
        )
    )


def test_normal_window():

    result = evaluate_window(
        create_window(10),
        create_profile()
    )

    assert result.status == "normal"

    assert result.findings == []


@pytest.mark.parametrize(
    "metric,value,event_type",
    [
        (
            "flow_count",
            20,
            "flow_count_spike"
        ),

        (
            "total_bytes",
            20000,
            "traffic_volume_spike"
        ),

        (
            "total_packets",
            200,
            "packet_count_spike"
        ),

        (
            "unique_destinations",
            8,
            "destination_diversity_spike"
        ),

        (
            "unique_destination_ports",
            10,
            "port_diversity_spike"
        )
    ]
)
def test_individual_detection_rule(
    metric,
    value,
    event_type
):

    window = create_window(
        10,
        **{metric: value}
    )

    result = evaluate_window(
        window,
        create_profile()
    )

    assert result.status == "anomalous"

    assert len(result.findings) == 1

    assert result.findings[0].event_type == event_type


def test_multiple_anomalies():

    window = create_window(
        10,
        flow_count=100,
        total_bytes=200000,
        total_packets=1200,
        unique_destinations=20,
        unique_destination_ports=35
    )

    result = evaluate_window(
        window,
        create_profile()
    )

    assert len(result.findings) == 5


def test_missing_profile():

    result = evaluate_window(
        create_window(10),
        None
    )

    assert result.status == "insufficient_data"

    assert result.profile_status == "missing"

    assert result.findings == []


def test_insufficient_profile():

    result = evaluate_window(
        create_window(10),
        create_profile(samples=5)
    )

    assert result.status == "insufficient_data"

    assert result.baseline_sample_count == 5

    assert result.findings == []


@pytest.mark.parametrize(
    "changes",
    [
        {
            "source_ip":
                "192.168.50.10"
        },

        {
            "traffic_source":
                "manual_test"
        },

        {
            "window_end":
                START + timedelta(minutes=12)
        }
    ]
)
def test_profile_mismatch(changes):

    window = create_window(
        10,
        **changes
    )

    with pytest.raises(
        ValueError,
        match="Behavioral profile mismatch"
    ):

        evaluate_window(
            window,
            create_profile()
        )


def test_overlapping_baseline_rejected():

    with pytest.raises(
        ValueError,
        match="Baseline overlaps observation window"
    ):

        evaluate_window(
            create_window(9),
            create_profile()
        )


def test_batch_detection():

    windows = [

        create_window(10),

        create_window(
            11,
            flow_count=100
        ),

        create_window(
            10,
            source_ip="192.168.50.30"
        )
    ]

    result = detect_windows(
        windows,
        create_profiles()
    )

    assert result["total_windows"] == 3

    assert result["normal_windows"] == 1

    assert result["anomalous_windows"] == 1

    assert result["insufficient_data_windows"] == 1

    assert result["anomaly_count"] == 1


def test_missing_metric_baseline():

    profile = create_profile()

    baselines = dict(
        profile.baselines
    )

    baselines.pop("flow_count")

    incomplete = replace(
        profile,
        baselines=baselines
    )

    result = evaluate_window(
        create_window(10),
        incomplete
    )

    assert result.status == "insufficient_data"


def test_invalid_observation():

    with pytest.raises(ValueError):

        evaluate_window(
            create_window(
                10,
                total_bytes=-1
            ),
            create_profile()
        )
