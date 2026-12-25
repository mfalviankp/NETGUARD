from collections import defaultdict

from dataclasses import dataclass

from datetime import datetime, timezone

from typing import Literal

from app.detection.anomaly_baseline import (
    AnomalyBaseline,
    build_baseline,
    validate_number
)

from app.detection.traffic_features import (
    TrafficFeatureWindow
)


METRIC_SCALE_FLOORS = {
    "flow_count": 1.0,
    "total_bytes": 1024.0,
    "total_packets": 10.0,
    "unique_destinations": 1.0,
    "unique_destination_ports": 1.0
}

DEFAULT_MIN_SAMPLES = 10

DEFAULT_MAX_HISTORY = 60

DEFAULT_MULTIPLIER = 3.5


ProfileKey = tuple[str, str, int]


@dataclass(frozen=True)
class BehavioralProfile:

    traffic_source: str

    source_ip: str

    window_seconds: int

    status: Literal[
        "ready",
        "insufficient_data"
    ]

    available_samples: int

    sample_count: int

    reference_cutoff: datetime

    first_window_start: datetime

    last_window_end: datetime

    baselines: dict[
        str,
        AnomalyBaseline | None
    ]


def require_utc(value: datetime) -> datetime:

    if (
        not isinstance(value, datetime)
        or value.tzinfo is None
        or value.utcoffset() is None
    ):

        raise ValueError(
            "Timezone-aware timestamp required"
        )

    return value.astimezone(
        timezone.utc
    )


def profile_key(
    window: TrafficFeatureWindow
) -> ProfileKey:

    start = require_utc(
        window.window_start
    )

    end = require_utc(
        window.window_end
    )

    duration = (
        end - start
    ).total_seconds()

    if (
        duration < 1
        or duration > 86400
        or not duration.is_integer()
    ):

        raise ValueError(
            "Invalid feature window duration"
        )

    return (
        window.traffic_source,
        window.source_ip,
        int(duration)
    )


def build_behavioral_profiles(
    windows: list[TrafficFeatureWindow],
    *,
    reference_cutoff: datetime,
    min_samples: int = DEFAULT_MIN_SAMPLES,
    max_history: int = DEFAULT_MAX_HISTORY,
    multiplier: float = DEFAULT_MULTIPLIER
) -> dict[ProfileKey, BehavioralProfile]:

    cutoff = require_utc(
        reference_cutoff
    )

    if (
        type(min_samples) is not int
        or min_samples < 3
    ):

        raise ValueError(
            "Invalid minimum sample count"
        )

    if (
        type(max_history) is not int
        or max_history < min_samples
    ):

        raise ValueError(
            "Invalid history limit"
        )

    factor = validate_number(
        multiplier,
        "Multiplier"
    )

    if factor <= 0:

        raise ValueError(
            "Multiplier must be positive"
        )

    groups = defaultdict(list)

    seen = set()

    for window in windows:

        key = profile_key(window)

        start = require_utc(
            window.window_start
        )

        end = require_utc(
            window.window_end
        )

        if end > cutoff:

            continue

        identity = (
            key,
            start
        )

        if identity in seen:

            raise ValueError(
                "Duplicate feature window"
            )

        seen.add(identity)

        groups[key].append(window)


    profiles = {}

    for key, history in groups.items():

        source, source_ip, duration = key

        history.sort(
            key=lambda window: window.window_start
        )

        selected = history[-max_history:]

        baselines = {}

        for metric, scale_floor in (
            METRIC_SCALE_FLOORS.items()
        ):

            values = [
                getattr(window, metric)
                for window in selected
            ]

            baselines[metric] = build_baseline(
                values,
                scale_floor=scale_floor,
                min_samples=min_samples,
                multiplier=factor
            )

        if len(selected) >= min_samples:

            status = "ready"

        else:

            status = "insufficient_data"

        profiles[key] = BehavioralProfile(
            traffic_source=source,
            source_ip=source_ip,
            window_seconds=duration,

            status=status,

            available_samples=len(history),

            sample_count=len(selected),

            reference_cutoff=cutoff,

            first_window_start=require_utc(
                selected[0].window_start
            ),

            last_window_end=require_utc(
                selected[-1].window_end
            ),

            baselines=baselines
        )

    return profiles
