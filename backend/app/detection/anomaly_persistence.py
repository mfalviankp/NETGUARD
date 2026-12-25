from collections.abc import Iterable
from ipaddress import ip_address

from sqlalchemy.orm import Session

from app.models.behavioral_anomaly import BehavioralAnomaly
from app.models.security_event import SecurityEvent

from app.detection.anomaly_event_generator import (
    GeneratedAnomalyEvent,
)

from app.detection.traffic_features import (
    LAB_NETWORK,
    ALLOWED_SOURCES,
)

from app.detection.behavioral_profile import require_utc


def persist_anomaly_events(
    db: Session,
    events: Iterable[GeneratedAnomalyEvent],
) -> dict:

    imported_ids = []

    duplicate_count = 0

    input_count = 0

    try:

        for generated in events:

            input_count += 1

            if (
                generated.source != "behavioral_anomaly_offline"
                or generated.event_type != "behavioral_anomaly"
                or generated.severity != "low"
                or generated.status != "new"
                or generated.risk_score is not None
            ):
                raise ValueError("Invalid anomaly event")

            if generated.traffic_source not in ALLOWED_SOURCES:
                raise ValueError("Unsupported traffic source")

            if (
                generated.source_ip is None
                or ip_address(str(generated.source_ip))
                not in LAB_NETWORK
            ):
                raise ValueError("Source is outside authorized lab")

            window_start = require_utc(
                generated.window_start
            )

            window_end = require_utc(
                generated.window_end
            )

            if window_end <= window_start:
                raise ValueError("Invalid observation window")

            if generated.baseline_sample_count <= 0:
                raise ValueError("Invalid baseline sample count")

            existing = db.get(
                BehavioralAnomaly,
                generated.fingerprint,
            )

            if existing is not None:

                duplicate_count += 1

                continue

            security_event = SecurityEvent(
                title=generated.title,
                description=generated.description,
                event_type="behavioral_anomaly",
                severity="low",
                source_ip=str(generated.source_ip),
                destination_ip=None,
                source_port=None,
                destination_port=None,
                protocol=None,
                signature_id=None,
                signature=None,
                source="behavioral_anomaly_offline",
                status="new",
                risk_score=None,
                detected_at=window_end,
            )

            db.add(security_event)

            db.flush()

            anomaly = BehavioralAnomaly(
                fingerprint=generated.fingerprint,
                security_event_id=security_event.id,
                traffic_source=generated.traffic_source,
                window_start=window_start,
                window_end=window_end,
                baseline_sample_count=(
                    generated.baseline_sample_count
                ),
                findings=[
                    finding.model_dump(mode="json")
                    for finding in generated.findings
                ],
            )

            db.add(anomaly)

            db.flush()

            imported_ids.append(
                security_event.id
            )

        db.commit()

    except Exception:

        db.rollback()

        raise

    return {
        "source": "behavioral_anomaly_offline",
        "input_events": input_count,
        "imported_count": len(imported_ids),
        "duplicate_count": duplicate_count,
        "imported_event_ids": imported_ids,
    }
