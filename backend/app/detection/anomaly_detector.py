from collections import Counter

from dataclasses import dataclass

from datetime import datetime

from typing import Literal

from app.detection.anomaly_baseline import (
    AnomalyObservation,
    evaluate_observation
)

from app.detection.behavioral_profile import (
    BehavioralProfile,
    ProfileKey,
    profile_key,
    require_utc
)

from app.detection.traffic_features import (
    TrafficFeatureWindow
)


DETECTION_RULES = {

    "flow_count": (
        "flow_count_spike",
        "flows"
    ),

    "total_bytes": (
        "traffic_volume_spike",
        "bytes"
    ),

    "total_packets": (
        "packet_count_spike",
        "packets"
    ),

    "unique_destinations": (
        "destination_diversity_spike",
        "destinations"
    ),

    "unique_destination_ports": (
        "port_diversity_spike",
        "ports"
    )
}


@dataclass(frozen=True)
class MetricDetection:

    metric: str

    event_type: str

    unit: str

    observation: AnomalyObservation


@dataclass(frozen=True)
class WindowDetection:

    traffic_source: str

    source_ip: str

    window_start: datetime

    window_end: datetime

    status: Literal[
        "normal",
        "anomalous",
        "insufficient_data"
    ]

    profile_status: Literal[
        "ready",
        "insufficient_data",
        "missing"
    ]

    baseline_sample_count: int

    assessments: tuple[MetricDetection, ...]

    @property
    def findings(self) -> list[MetricDetection]:

        return [
            assessment
            for assessment in self.assessments
            if assessment.observation.status == "anomalous"
        ]


def evaluate_window(
    window: TrafficFeatureWindow,
    profile: BehavioralProfile | None
) -> WindowDetection:

    key = profile_key(window)

    start = require_utc(
        window.window_start
    )

    end = require_utc(
        window.window_end
    )

    if profile is not None:

        expected_key = (
            profile.traffic_source,
            profile.source_ip,
            profile.window_seconds
        )

        if key != expected_key:

            raise ValueError(
                "Behavioral profile mismatch"
            )

        if (
            require_utc(
                profile.reference_cutoff
            ) > start

            or require_utc(
                profile.last_window_end
            ) > start
        ):

            raise ValueError(
                "Baseline overlaps observation window"
            )

        profile_status = profile.status

        sample_count = profile.sample_count

    else:

        profile_status = "missing"

        sample_count = 0


    assessments = []

    for metric, rule in DETECTION_RULES.items():

        event_type, unit = rule

        value = getattr(
            window,
            metric
        )

        baseline = None

        if (
            profile is not None
            and profile.status == "ready"
        ):

            baseline = profile.baselines.get(
                metric
            )

        observation = evaluate_observation(
            value,
            baseline
        )

        assessments.append(
            MetricDetection(
                metric=metric,
                event_type=event_type,
                unit=unit,
                observation=observation
            )
        )


    statuses = {
        assessment.observation.status
        for assessment in assessments
    }

    if "anomalous" in statuses:

        status = "anomalous"

    elif "insufficient_data" in statuses:

        status = "insufficient_data"

    else:

        status = "normal"

    return WindowDetection(
        traffic_source=window.traffic_source,

        source_ip=window.source_ip,

        window_start=start,

        window_end=end,

        status=status,

        profile_status=profile_status,

        baseline_sample_count=sample_count,

        assessments=tuple(assessments)
    )


def detect_windows(
    windows: list[TrafficFeatureWindow],
    profiles: dict[ProfileKey, BehavioralProfile]
) -> dict:

    results = []

    status_counts = Counter()

    anomaly_type_counts = Counter()

    for window in windows:

        profile = profiles.get(
            profile_key(window)
        )

        result = evaluate_window(
            window,
            profile
        )

        results.append(result)

        status_counts[result.status] += 1

        for finding in result.findings:

            anomaly_type_counts[
                finding.event_type
            ] += 1

    return {
        "total_windows": len(results),

        "normal_windows":
            status_counts["normal"],

        "anomalous_windows":
            status_counts["anomalous"],

        "insufficient_data_windows":
            status_counts["insufficient_data"],

        "anomaly_count": sum(
            anomaly_type_counts.values()
        ),

        "anomaly_type_counts": dict(
            anomaly_type_counts
        ),

        "results": results
    }
