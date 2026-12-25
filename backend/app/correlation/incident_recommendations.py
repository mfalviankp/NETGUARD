import argparse
import hashlib
import json
import re

from datetime import datetime
from collections.abc import Iterable

from sqlalchemy.orm import Session

from app.database.session import (
    DATABASE_PATH,
    SessionLocal,
)

from app.correlation.risk_scoring import (
    classify_risk_level,
    classify_assessment_scope,
)

from app.correlation.event_correlation import (
    DEFAULT_WINDOW_SECONDS,
    SUPPORTED_SOURCES,
)

from app.correlation.database_correlation import (
    correlate_security_events,
)


RECOMMENDATION_VERSION = 1

MIN_RECOMMENDATION_SCORE = 60


def validate_group(group: dict):

    fingerprint = group["fingerprint"]

    if (
        not isinstance(fingerprint, str)
        or re.fullmatch(
            r"[a-f0-9]{64}",
            fingerprint,
        ) is None
    ):

        raise ValueError(
            "Invalid correlation fingerprint"
        )

    event_ids = group["event_ids"]

    if (
        not isinstance(event_ids, (list, tuple))
        or len(event_ids) < 2
        or any(
            type(value) is not int or value <= 0
            for value in event_ids
        )
        or len(set(event_ids)) != len(event_ids)
        or type(group["event_count"]) is not int
        or group["event_count"] != len(event_ids)
    ):

        raise ValueError(
            "Invalid correlated event IDs"
        )

    scope = group["assessment_scope"]

    source = group["source"]

    event_types = group["event_types"]

    if (
        source not in SUPPORTED_SOURCES
        or not event_types
    ):

        raise ValueError(
            "Invalid correlation provenance"
        )

    expected_scopes = {
        classify_assessment_scope(
            source,
            event_type,
        )
        for event_type in event_types
    }

    if (
        scope not in {
            "lab_or_synthetic",
            "offline_alert_review",
        }
        or expected_scopes != {scope}
    ):

        raise ValueError(
            "Invalid assessment scope"
        )

    risk = group["risk"]

    expected_level = classify_risk_level(
        risk["risk_score"]
    )

    if risk["risk_level"] != expected_level:

        raise ValueError(
            "Risk score and risk level do not match"
        )

    if (
        risk["assessment_scope"] != scope
        or risk["is_test_data"]
        is not (scope == "lab_or_synthetic")
    ):

        raise ValueError(
            "Inconsistent risk provenance"
        )

    if risk["automatic_response_allowed"] is not False:

        raise ValueError(
            "Automatic response is not permitted"
        )


def create_recommendation_id(
    group: dict,
) -> str:

    payload = {
        "version": RECOMMENDATION_VERSION,
        "correlation_fingerprint": group["fingerprint"],
        "event_ids": sorted(
            group["event_ids"]
        ),
        "risk_score": group["risk"]["risk_score"],
        "assessment_scope": group["assessment_scope"],
    }

    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
    )

    return hashlib.sha256(
        canonical.encode("utf-8")
    ).hexdigest()


def build_recommendation(
    group: dict,
) -> dict:

    risk = group["risk"]

    is_test_data = risk["is_test_data"]

    source_ip = group["source_ip"]

    if is_test_data:

        recommendation_type = "lab_review"

        title = (
            f"Lab correlation review: {source_ip}"
        )

        description = (
            f"{group['event_count']} laboratory or synthetic "
            f"events were correlated for {source_ip}. "
            f"Risk score: {risk['risk_score']}. "
            "This is a test-data investigation recommendation, "
            "not a confirmed security incident."
        )

        actions = [
            "Review the correlated laboratory event records.",
            "Verify timestamps and dataset provenance.",
            "Compare findings with the expected lab scenario.",
            "Do not escalate synthetic records as real incidents.",
        ]

    else:

        recommendation_type = "incident_review"

        title = (
            f"Investigate correlated events from {source_ip}"
        )

        description = (
            f"{group['event_count']} offline security alerts "
            f"were correlated for {source_ip}. "
            f"Risk score: {risk['risk_score']}. "
            "Analyst validation is required before "
            "declaring a security incident."
        )

        actions = [
            "Review linked security event records.",
            "Validate event timestamps and alert provenance.",
            "Review the affected assets and available logs.",
            "Evaluate whether a manual incident is warranted.",
        ]

    return {
        "recommendation_id": create_recommendation_id(
            group
        ),
        "correlation_fingerprint": group["fingerprint"],
        "recommendation_type": recommendation_type,
        "title": title,
        "description": description,
        "source": group["source"],
        "dataset_key": group["dataset_key"],
        "source_ip": source_ip,
        "destination_ips": list(
            group["destination_ips"]
        ),
        "event_ids": list(group["event_ids"]),
        "event_types": list(group["event_types"]),
        "event_count": group["event_count"],
        "first_seen": group["first_seen"],
        "last_seen": group["last_seen"],
        "risk_score": risk["risk_score"],
        "risk_level": risk["risk_level"],
        "assessment_scope": group["assessment_scope"],
        "is_test_data": is_test_data,
        "review_status": "pending_review",
        "recommended_actions": actions,
        "incident_created": False,
        "automatic_response_allowed": False,
    }


def generate_incident_recommendations(
    groups: Iterable[dict],
) -> dict:

    recommendations = []

    seen = {}

    input_groups = 0

    duplicate_groups = 0

    skipped_below_threshold = 0

    for group in groups:

        input_groups += 1

        validate_group(group)

        fingerprint = group["fingerprint"]

        if fingerprint in seen:

            if seen[fingerprint] != group:

                raise ValueError(
                    "Conflicting correlation group fingerprint"
                )

            duplicate_groups += 1

            continue

        seen[fingerprint] = group

        if (
            group["risk"]["risk_score"]
            < MIN_RECOMMENDATION_SCORE
        ):

            skipped_below_threshold += 1

            continue

        recommendations.append(
            build_recommendation(group)
        )

    recommendations.sort(
        key=lambda item: (
            -item["risk_score"],
            item["source_ip"],
            item["recommendation_id"],
        )
    )

    lab_count = sum(
        item["is_test_data"]
        for item in recommendations
    )

    return {
        "input_groups": input_groups,
        "minimum_risk_score": MIN_RECOMMENDATION_SCORE,
        "duplicate_groups": duplicate_groups,
        "skipped_below_threshold": skipped_below_threshold,
        "recommended_count": len(recommendations),
        "lab_recommendations": lab_count,
        "analyst_review_recommendations": (
            len(recommendations) - lab_count
        ),
        "incidents_created": 0,
        "recommendations": recommendations,
    }


def recommend_incidents_from_database(
    db: Session,
    *,
    start_at: datetime,
    end_at: datetime,
    source: str | None = None,
    window_seconds: int = DEFAULT_WINDOW_SECONDS,
    min_events: int = 2,
) -> dict:

    correlation = correlate_security_events(
        db,
        start_at=start_at,
        end_at=end_at,
        source=source,
        window_seconds=window_seconds,
        min_events=min_events,
    )

    result = generate_incident_recommendations(
        correlation["groups"]
    )

    return {
        "source": "correlation_recommendation_engine",
        "mode": "preview",
        "analysis_range": correlation["analysis_range"],
        "correlation_group_count": correlation["group_count"],
        **result,
    }


def main():

    parser = argparse.ArgumentParser(
        description="NETGUARD incident recommendation preview"
    )

    parser.add_argument(
        "--start-at",
        required=True,
    )

    parser.add_argument(
        "--end-at",
        required=True,
    )

    parser.add_argument(
        "--source",
        choices=sorted(SUPPORTED_SOURCES),
        default=None,
    )

    parser.add_argument(
        "--window-seconds",
        type=int,
        default=DEFAULT_WINDOW_SECONDS,
    )

    parser.add_argument(
        "--min-events",
        type=int,
        default=2,
    )

    args = parser.parse_args()

    if not DATABASE_PATH.is_file():

        parser.error(
            "NETGUARD database not found"
        )

    try:

        with SessionLocal() as db:

            result = recommend_incidents_from_database(
                db,
                start_at=datetime.fromisoformat(
                    args.start_at
                ),
                end_at=datetime.fromisoformat(
                    args.end_at
                ),
                source=args.source,
                window_seconds=args.window_seconds,
                min_events=args.min_events,
            )

        print(
            json.dumps(
                result,
                indent=4,
            )
        )

    except ValueError as exc:

        parser.error(str(exc))


if __name__ == "__main__":

    main()
