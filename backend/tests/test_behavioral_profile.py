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
    METRIC_SCALE_FLOORS,
    build_behavioral_profiles
)


START = datetime(
    2026, 12, 25, 5, 0, 0,
    tzinfo=timezone.utc
)


def create_window(
    index,
    *,
    source="synthetic_pcap",
    source_ip="192.168.50.20",
    seconds=60,
    flow_count=10
):

    start = START + timedelta(
        seconds=index * seconds
    )

    return TrafficFeatureWindow(
        traffic_source=source,

        source_ip=source_ip,

        window_start=start,

        window_end=start + timedelta(
            seconds=seconds
        ),

        flow_count=flow_count,

        total_bytes=flow_count * 1000,

        total_packets=flow_count * 10,

        unique_destinations=2,

        unique_destination_ports=3,

        protocol_counts={
            "TCP": flow_count
        }
    )


def train(windows, **options):

    options.setdefault(
        "reference_cutoff",
        START + timedelta(hours=2)
    )

    return build_behavioral_profiles(
        windows,
        **options
    )


def test_ready_profile_multiple_metrics():

    windows = [
        create_window(index)
        for index in range(10)
    ]

    profiles = train(windows)

    profile = next(
        iter(profiles.values())
    )

    assert profile.status == "ready"

    assert profile.sample_count == 10

    assert profile.baselines.keys() == (
        METRIC_SCALE_FLOORS.keys()
    )

    assert all(
        baseline is not None
        for baseline in profile.baselines.values()
    )


def test_profile_isolation():

    windows = []

    for index in range(3):

        windows.extend([

            create_window(index),

            create_window(
                index,
                source_ip="192.168.50.10"
            ),

            create_window(
                index,
                source="manual_test"
            ),

            create_window(
                index,
                seconds=120
            )
        ])

    profiles = train(
        windows,
        min_samples=3
    )

    assert len(profiles) == 4


def test_excludes_current_and_future_windows():

    windows = [
        create_window(index)
        for index in range(10)
    ]

    windows.append(
        create_window(
            10,
            flow_count=100
        )
    )

    windows.append(
        create_window(
            11,
            flow_count=200
        )
    )

    cutoff = START + timedelta(
        minutes=10
    )

    profiles = train(
        windows,
        reference_cutoff=cutoff
    )

    profile = next(
        iter(profiles.values())
    )

    assert profile.sample_count == 10

    assert profile.last_window_end == cutoff

    assert profile.baselines[
        "flow_count"
    ].median == 10


def test_reference_history_limit():

    windows = [
        create_window(
            index,
            flow_count=1000 if index < 5 else 10
        )
        for index in range(15)
    ]

    profiles = train(
        windows,
        max_history=10
    )

    profile = next(
        iter(profiles.values())
    )

    assert profile.available_samples == 15

    assert profile.sample_count == 10

    assert profile.baselines[
        "flow_count"
    ].median == 10


def test_insufficient_samples():

    profiles = train([
        create_window(index)
        for index in range(5)
    ])

    profile = next(
        iter(profiles.values())
    )

    assert profile.status == "insufficient_data"

    assert all(
        baseline is None
        for baseline in profile.baselines.values()
    )


def test_metric_specific_floors():

    profiles = train([
        create_window(index)
        for index in range(10)
    ])

    profile = next(
        iter(profiles.values())
    )

    assert profile.baselines[
        "total_bytes"
    ].robust_scale == 1024.0

    assert profile.baselines[
        "total_packets"
    ].robust_scale == 10.0

    assert profile.baselines[
        "flow_count"
    ].robust_scale == 1.0


def test_duplicate_window_rejected():

    window = create_window(0)

    with pytest.raises(
        ValueError,
        match="Duplicate feature window"
    ):

        train([window, window])


def test_invalid_window_duration():

    window = create_window(0)

    invalid = replace(
        window,
        window_end=window.window_start
    )

    with pytest.raises(
        ValueError,
        match="Invalid feature window duration"
    ):

        train([invalid])


def test_naive_cutoff_rejected():

    with pytest.raises(ValueError):

        train(
            [],
            reference_cutoff=START.replace(
                tzinfo=None
            )
        )


def test_empty_reference():

    result = train(
        [create_window(10)],
        reference_cutoff=START
    )

    assert result == {}


@pytest.mark.parametrize(
    "options",
    [
        {"min_samples": 0},
        {"max_history": 9},
        {"multiplier": 0}
    ]
)
def test_invalid_configuration(options):

    with pytest.raises(ValueError):

        train([], **options)


def test_timezone_cutoff():

    local_cutoff = (
        START + timedelta(minutes=10)
    ).astimezone(
        timezone(timedelta(hours=7))
    )

    profiles = train(
        [
            create_window(index)
            for index in range(10)
        ],

        reference_cutoff=local_cutoff
    )

    profile = next(
        iter(profiles.values())
    )

    assert profile.status == "ready"

    assert profile.reference_cutoff == (
        START + timedelta(minutes=10)
    )
