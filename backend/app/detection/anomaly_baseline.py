import math

from collections.abc import Iterable
from dataclasses import dataclass
from statistics import median
from typing import Literal

MAD_SCALE = 1.4826

DEFAULT_MIN_SAMPLES = 10

DEFAULT_MULTIPLIER = 3.5

@dataclass(frozen=True)
class AnomalyBaseline:

    sample_count: int

    median: float

    mad: float

    robust_scale: float

    scale_floor: float

    multiplier: float

    upper_threshold: float

@dataclass(frozen=True)
class AnomalyObservation:

    status: Literal[
        "normal",
        "anomalous",
        "insufficient_data"
    ]

    observed_value: float

    baseline_median: float | None

    upper_threshold: float | None

    anomaly_score: float | None

def validate_number(
    value,
    label: str
) -> float:

    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
    ):

        raise ValueError(
            f"{label} must be numeric"
        )

    try:

        number = float(value)

    except OverflowError as exc:

        raise ValueError(
            f"{label} must be finite"
        ) from exc

    if not math.isfinite(number):

        raise ValueError(
            f"{label} must be finite"
        )

    if number < 0:

        raise ValueError(
            f"{label} must be non-negative"
        )

    return number

def build_baseline(
    samples: Iterable[int | float],
    *,
    scale_floor: float,
    min_samples: int = DEFAULT_MIN_SAMPLES,
    multiplier: float = DEFAULT_MULTIPLIER
) -> AnomalyBaseline | None:

    if (
        type(min_samples) is not int
        or min_samples < 3
    ):

        raise ValueError(
            "Minimum samples must be at least 3"
        )

    floor = validate_number(
        scale_floor,
        "Scale floor"
    )

    factor = validate_number(
        multiplier,
        "Multiplier"
    )

    if floor <= 0:

        raise ValueError(
            "Scale floor must be positive"
        )

    if factor <= 0:

        raise ValueError(
            "Multiplier must be positive"
        )

    values = [
        validate_number(value, "Sample")
        for value in samples
    ]

    if len(values) < min_samples:

        return None

    center = float(
        median(values)
    )

    deviations = [
        abs(value - center)
        for value in values
    ]

    mad = float(
        median(deviations)
    )

    robust_scale = max(
        MAD_SCALE * mad,
        floor
    )

    upper_threshold = (
        center + factor * robust_scale
    )

    if not math.isfinite(upper_threshold):

        raise ValueError(
            "Baseline threshold must be finite"
        )

    return AnomalyBaseline(
        sample_count=len(values),
        median=center,
        mad=mad,
        robust_scale=robust_scale,
        scale_floor=floor,
        multiplier=factor,
        upper_threshold=upper_threshold
    )

def evaluate_observation(
    value: int | float,
    baseline: AnomalyBaseline | None
) -> AnomalyObservation:

    observation = validate_number(
        value,
        "Observation"
    )

    if baseline is None:

        return AnomalyObservation(
            status="insufficient_data",
            observed_value=observation,
            baseline_median=None,
            upper_threshold=None,
            anomaly_score=None
        )

    score = (
        observation - baseline.median
    ) / baseline.robust_scale

    if not math.isfinite(score):

        raise ValueError(
            "Anomaly score must be finite"
        )

    if observation > baseline.upper_threshold:

        status = "anomalous"

    else:

        status = "normal"

    return AnomalyObservation(
        status=status,
        observed_value=observation,
        baseline_median=baseline.median,
        upper_threshold=baseline.upper_threshold,
        anomaly_score=score
    )
