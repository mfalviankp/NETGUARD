from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.traffic_flow import TrafficFlow

from app.schemas.anomaly_analysis import (
    AnomalyAnalysisRequest,
)

from app.detection.traffic_features import (
    extract_flow_features,
    MAX_QUERY_FLOWS,
)

from app.detection.behavioral_profile import (
    build_behavioral_profiles,
)

from app.detection.anomaly_detector import (
    detect_windows,
)

from app.detection.anomaly_event_generator import (
    generate_anomaly_events,
)

from app.detection.anomaly_persistence import (
    persist_anomaly_events,
)


MIN_BASELINE_SAMPLES = 10

MAX_BASELINE_HISTORY = 60

MAX_PREVIEW_EVENTS = 100


class AnalysisLimitError(ValueError):

    pass


def analyze_offline_traffic(
    db: Session,
    request: AnomalyAnalysisRequest,
) -> dict:

    statement = (
        select(TrafficFlow)
        .where(
            TrafficFlow.source == request.source,
            TrafficFlow.started_at >= request.reference_start,
            TrafficFlow.started_at < request.observation_end,
        )
        .order_by(
            TrafficFlow.started_at,
            TrafficFlow.id,
        )
        .limit(MAX_QUERY_FLOWS + 1)
    )

    flows = db.scalars(statement).all()

    if len(flows) > MAX_QUERY_FLOWS:

        raise AnalysisLimitError(
            "Too many traffic flows. "
            "Select a smaller analysis range."
        )

    features = extract_flow_features(
        flows,
        source=request.source,
        window_seconds=request.window_seconds,
    )

    windows = features["windows"]

    reference_windows = [
        window
        for window in windows
        if (
            window.window_start >= request.reference_start
            and window.window_end <= request.reference_cutoff
        )
    ]

    observation_windows = [
        window
        for window in windows
        if (
            window.window_start >= request.reference_cutoff
            and window.window_end <= request.observation_end
        )
    ]

    profiles = build_behavioral_profiles(
        reference_windows,
        reference_cutoff=request.reference_cutoff,
        min_samples=MIN_BASELINE_SAMPLES,
        max_history=MAX_BASELINE_HISTORY,
    )

    detection = detect_windows(
        observation_windows,
        profiles,
    )

    generated = generate_anomaly_events(
        detection["results"]
    )

    generated_events = generated["events"]

    persistence = None

    if request.persist:

        persistence = persist_anomaly_events(
            db,
            generated_events,
        )

    ready_profiles = sum(
        profile.status == "ready"
        for profile in profiles.values()
    )

    return {
        "source": "behavioral_anomaly_offline",

        "traffic_source": request.source,

        "mode": (
            "persist"
            if request.persist
            else "preview"
        ),

        "analysis_range": {
            "reference_start": (
                request.reference_start.isoformat()
            ),
            "reference_cutoff": (
                request.reference_cutoff.isoformat()
            ),
            "observation_end": (
                request.observation_end.isoformat()
            ),
            "window_seconds": request.window_seconds,
        },

        "feature_extraction": {
            "input_flows": features["input_flows"],
            "processed_flows": features["processed_flows"],
            "invalid_flows": features["invalid_flows"],
            "ignored_outside_lab": (
                features["ignored_outside_lab"]
            ),
            "total_windows": features["window_count"],
        },

        "baseline": {
            "reference_windows": len(reference_windows),
            "total_profiles": len(profiles),
            "ready_profiles": ready_profiles,
            "insufficient_profiles": (
                len(profiles) - ready_profiles
            ),
            "minimum_samples": MIN_BASELINE_SAMPLES,
            "maximum_history": MAX_BASELINE_HISTORY,
        },

        "detection": {
            "total_windows": detection["total_windows"],
            "normal_windows": detection["normal_windows"],
            "anomalous_windows": detection["anomalous_windows"],
            "insufficient_data_windows": (
                detection["insufficient_data_windows"]
            ),
            "anomaly_count": detection["anomaly_count"],
            "anomaly_type_counts": (
                detection["anomaly_type_counts"]
            ),
        },

        "generated_events": generated["generated_count"],

        "persistence": persistence,

        "event_preview": [
            event.model_dump(mode="json")
            for event in generated_events[:MAX_PREVIEW_EVENTS]
        ],

        "preview_truncated": (
            len(generated_events) > MAX_PREVIEW_EVENTS
        ),

        "limitations": [
            "Offline analysis of authorized laboratory data.",
            "Reference traffic is user-selected, not verified clean.",
            "Statistical anomalies are not confirmed attacks.",
            "Missing traffic windows are not treated as zero traffic.",
            "No automated firewall action is performed.",
        ],
    }
