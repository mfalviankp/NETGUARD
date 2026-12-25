import hashlib
import json

from datetime import datetime

from typing import Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field
)

from app.schemas.security_event import (
    SecurityEventCreate
)

from app.detection.anomaly_detector import (
    WindowDetection
)

from app.detection.behavioral_profile import (
    require_utc
)

from app.detection.traffic_features import (
    ALLOWED_SOURCES,
    LAB_NETWORK,
    parse_ip
)


GENERATOR_VERSION = 1


class AnomalyFinding(BaseModel):

    model_config = ConfigDict(
        allow_inf_nan=False
    )

    metric: str

    event_type: str

    unit: str

    observed_value: float = Field(
        ge=0
    )

    baseline_median: float = Field(
        ge=0
    )

    upper_threshold: float = Field(
        ge=0
    )

    anomaly_score: float = Field(
        gt=0
    )


class GeneratedAnomalyEvent(SecurityEventCreate):

    source: Literal[
        "behavioral_anomaly_offline"
    ] = "behavioral_anomaly_offline"

    status: Literal["new"] = "new"

    risk_score: None = None

    detected_at: datetime

    traffic_source: str

    window_start: datetime

    window_end: datetime

    baseline_sample_count: int

    fingerprint: str = Field(
        min_length=64,
        max_length=64,
        pattern=r"^[a-f0-9]{64}$"
    )

    findings: list[AnomalyFinding] = Field(
        min_length=1
    )


def event_fingerprint(
    result: WindowDetection
) -> str:

    identity = {

        "generator_version":
            GENERATOR_VERSION,

        "traffic_source":
            result.traffic_source,

        "source_ip":
            str(parse_ip(result.source_ip)),

        "window_start":
            require_utc(
                result.window_start
            ).isoformat(),

        "window_end":
            require_utc(
                result.window_end
            ).isoformat()
    }

    canonical = json.dumps(
        identity,
        sort_keys=True,
        separators=(",", ":")
    )

    return hashlib.sha256(
        canonical.encode("utf-8")
    ).hexdigest()


def generate_anomaly_event(
    result: WindowDetection
) -> GeneratedAnomalyEvent | None:

    if result.status != "anomalous":

        return None

    if result.traffic_source not in ALLOWED_SOURCES:

        raise ValueError(
            "Unsupported traffic source"
        )

    source_ip = parse_ip(
        result.source_ip
    )

    if source_ip not in LAB_NETWORK:

        raise ValueError(
            "Source IP outside authorized lab"
        )

    start = require_utc(
        result.window_start
    )

    end = require_utc(
        result.window_end
    )

    if end <= start:

        raise ValueError(
            "Invalid observation window"
        )

    if (
        result.profile_status != "ready"
        or result.baseline_sample_count <= 0
    ):

        raise ValueError(
            "Anomaly requires a ready baseline"
        )

    if not result.findings:

        raise ValueError(
            "Anomalous window has no findings"
        )

    findings = []

    for detection in result.findings:

        observation = detection.observation

        if (
            observation.baseline_median is None

            or observation.upper_threshold is None

            or observation.anomaly_score is None

            or observation.observed_value
                <= observation.upper_threshold
        ):

            raise ValueError(
                "Incomplete anomaly finding"
            )

        findings.append(
            AnomalyFinding(

                metric=detection.metric,

                event_type=detection.event_type,

                unit=detection.unit,

                observed_value=(
                    observation.observed_value
                ),

                baseline_median=(
                    observation.baseline_median
                ),

                upper_threshold=(
                    observation.upper_threshold
                ),

                anomaly_score=(
                    observation.anomaly_score
                )
            )
        )


    summary = "; ".join(

        (
            f"{finding.metric}: "
            f"{finding.observed_value:.6g} "
            f"{finding.unit}, "
            f"threshold "
            f"{finding.upper_threshold:.6g}, "
            f"score "
            f"{finding.anomaly_score:.6g}"
        )

        for finding in findings
    )

    description = (
        f"Offline behavioral anomaly detected "
        f"in dataset {result.traffic_source}. "
        f"Observation window: "
        f"{start.isoformat()} to {end.isoformat()}. "
        f"Baseline samples: "
        f"{result.baseline_sample_count}. "
        f"Findings: {summary}. "
        f"Statistical deviation requires review "
        f"and is not evidence of a confirmed attack."
    )

    return GeneratedAnomalyEvent(

        title=(
            f"Behavioral anomaly on {source_ip}"
        ),

        description=description,

        event_type="behavioral_anomaly",

        severity="low",

        source_ip=str(source_ip),

        destination_ip=None,

        source_port=None,

        destination_port=None,

        protocol=None,

        signature_id=None,

        signature=None,

        detected_at=end,

        traffic_source=result.traffic_source,

        window_start=start,

        window_end=end,

        baseline_sample_count=(
            result.baseline_sample_count
        ),

        fingerprint=event_fingerprint(
            result
        ),

        findings=findings
    )


def generate_anomaly_events(
    results: list[WindowDetection]
) -> dict:

    events = []

    seen = set()

    skipped_normal = 0

    skipped_insufficient = 0

    duplicate_count = 0

    for result in results:

        if result.status == "normal":

            skipped_normal += 1

            continue

        if result.status == "insufficient_data":

            skipped_insufficient += 1

            continue

        event = generate_anomaly_event(
            result
        )

        if event is None:

            continue

        if event.fingerprint in seen:

            duplicate_count += 1

            continue

        seen.add(event.fingerprint)

        events.append(event)


    return {

        "input_windows": len(results),

        "generated_count": len(events),

        "skipped_normal": skipped_normal,

        "skipped_insufficient":
            skipped_insufficient,

        "duplicate_count": duplicate_count,

        "events": events
    }
