import hashlib
import json

from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.security_event import SecurityEvent

from app.models.correlation import (
    CorrelationRecord,
    CorrelationEventLink,
    IncidentRecommendationRecord,
)

from app.correlation.incident_recommendations import (
    generate_incident_recommendations,
)


def create_snapshot_id(group: dict) -> str:

    canonical = json.dumps(
        group,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )

    return hashlib.sha256(
        canonical.encode("utf-8")
    ).hexdigest()


def parse_utc(value: str) -> datetime:

    timestamp = datetime.fromisoformat(value)

    if (
        timestamp.tzinfo is None
        or timestamp.utcoffset() is None
    ):

        raise ValueError(
            "Timezone-aware timestamp required"
        )

    return timestamp.astimezone(
        timezone.utc
    )


def require_security_events(
    db: Session,
    event_ids: list[int],
):

    found = set()

    for offset in range(
        0,
        len(event_ids),
        500,
    ):

        batch = event_ids[offset:offset + 500]

        found.update(
            db.scalars(
                select(SecurityEvent.id)
                .where(
                    SecurityEvent.id.in_(batch)
                )
            ).all()
        )

    if found != set(event_ids):

        raise ValueError(
            "One or more linked security events do not exist"
        )


def persist_correlation_results(
    db: Session,
    correlation_result: dict,
) -> dict:

    imported_ids = []

    duplicate_count = 0

    recommendation_count = 0

    try:

        if (
            correlation_result.get("source")
            != "security_event_database"
            or correlation_result.get("mode")
            != "preview"
        ):

            raise ValueError(
                "Invalid correlation analysis result"
            )

        groups = correlation_result["groups"]

        if not isinstance(groups, list):

            raise ValueError(
                "Correlation groups must be a list"
            )

        recommendation_result = (
            generate_incident_recommendations(
                groups
            )
        )

        recommendations = {
            item["correlation_fingerprint"]: item

            for item in recommendation_result[
                "recommendations"
            ]
        }

        for group in groups:

            snapshot_id = create_snapshot_id(
                group
            )

            existing = db.get(
                CorrelationRecord,
                snapshot_id,
            )

            if existing is not None:

                duplicate_count += 1

                continue

            window_start = parse_utc(
                group["window_start"]
            )

            window_end = parse_utc(
                group["window_end"]
            )

            first_seen = parse_utc(
                group["first_seen"]
            )

            last_seen = parse_utc(
                group["last_seen"]
            )

            if not (
                window_start
                <= first_seen
                <= last_seen
                < window_end
            ):

                raise ValueError(
                    "Invalid correlation observation window"
                )

            event_ids = list(
                group["event_ids"]
            )

            require_security_events(
                db,
                event_ids,
            )

            risk = group["risk"]

            record = CorrelationRecord(
                snapshot_id=snapshot_id,
                fingerprint=group["fingerprint"],
                source=group["source"],
                dataset_key=group["dataset_key"],
                assessment_scope=group["assessment_scope"],
                source_ip=group["source_ip"],
                window_start=window_start,
                window_end=window_end,
                event_count=group["event_count"],
                risk_score=risk["risk_score"],
                risk_level=risk["risk_level"],
                details=group,
            )

            db.add(record)

            db.flush()

            db.add_all([
                CorrelationEventLink(
                    correlation_snapshot_id=snapshot_id,
                    security_event_id=event_id,
                )

                for event_id in event_ids
            ])

            recommendation = recommendations.get(
                group["fingerprint"]
            )

            if recommendation is not None:

                db.add(
                    IncidentRecommendationRecord(
                        correlation_snapshot_id=snapshot_id,
                        recommendation_id=(
                            recommendation["recommendation_id"]
                        ),
                        recommendation_type=(
                            recommendation["recommendation_type"]
                        ),
                        review_status="pending_review",
                        risk_score=recommendation["risk_score"],
                        risk_level=recommendation["risk_level"],
                        is_test_data=recommendation["is_test_data"],
                        details=recommendation,
                    )
                )

                recommendation_count += 1

            db.flush()

            imported_ids.append(
                snapshot_id
            )

        db.commit()

    except Exception:

        db.rollback()

        raise

    return {
        "source": "correlation_database",
        "input_groups": len(groups),
        "imported_count": len(imported_ids),
        "duplicate_count": duplicate_count,
        "recommendations_saved": recommendation_count,
        "imported_snapshot_ids": imported_ids,
        "incidents_created": 0,
        "automatic_response_allowed": False,
    }
