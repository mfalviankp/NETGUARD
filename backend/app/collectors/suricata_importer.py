import argparse
import hashlib
import json

from collections import Counter
from pathlib import Path

from sqlalchemy.orm import Session

from app.database.session import (
    SessionLocal,
    init_db
)

from app.models.security_event import SecurityEvent

from app.models.suricata_import import (
    SuricataImportedAlert
)

from app.collectors.suricata_eve import (
    collect_eve_alerts
)

from app.collectors.suricata_normalizer import (
    NormalizationError,
    normalize_alert
)

from app.collectors.suricata_classifier import (
    ClassifiedSuricataEvent,
    classify_event
)


def fingerprint_alert(event: dict) -> str:

    canonical = json.dumps(
        event,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False
    )

    return hashlib.sha256(
        canonical.encode("utf-8")
    ).hexdigest()


def _to_security_event(
    event: ClassifiedSuricataEvent
) -> SecurityEvent:

    priority = (
        str(event.suricata_priority)
        if event.suricata_priority is not None
        else "unmapped"
    )

    description = (
        f"{event.description or ''} "
        f"Suricata priority: {priority}. "
        f"Category: {event.suricata_category or 'unknown'}. "
        f"Action: {event.suricata_action or 'unknown'}."
    )

    return SecurityEvent(
        title=event.title,
        description=description,
        event_type=event.event_type,
        severity=event.severity,

        source_ip=(
            str(event.source_ip)
            if event.source_ip is not None
            else None
        ),

        destination_ip=(
            str(event.destination_ip)
            if event.destination_ip is not None
            else None
        ),

        source_port=event.source_port,
        destination_port=event.destination_port,
        protocol=event.protocol,
        signature_id=event.signature_id,
        signature=event.signature,

        source=event.source,
        status=event.status,
        risk_score=None,

        detected_at=event.detected_at
    )


def import_eve_file(
    db: Session,
    path: str | Path
) -> dict:

    collection = collect_eve_alerts(path)

    imported_ids = []

    duplicate_count = 0
    imported_lab_events = 0

    rejection_counts = Counter()

    try:

        for raw_event in collection["alerts"]:

            try:

                normalized = normalize_alert(
                    raw_event
                )

                classified = classify_event(
                    normalized
                )

            except NormalizationError as exc:

                rejection_counts[str(exc)] += 1

                continue

            try:

                fingerprint = fingerprint_alert(
                    raw_event
                )

            except (
                ValueError,
                TypeError,
                RecursionError
            ):

                rejection_counts[
                    "invalid_fingerprint"
                ] += 1

                continue

            existing = db.get(
                SuricataImportedAlert,
                fingerprint
            )

            if existing is not None:

                duplicate_count += 1

                continue

            security_event = _to_security_event(
                classified
            )

            db.add(security_event)

            db.flush()

            ledger = SuricataImportedAlert(
                fingerprint=fingerprint,
                security_event_id=security_event.id
            )

            db.add(ledger)

            db.flush()

            imported_ids.append(
                security_event.id
            )

            if classified.event_type == "lab_validation":

                imported_lab_events += 1

        db.commit()

    except Exception:

        db.rollback()

        raise

    return {
        "source": "suricata_eve_offline",
        "input_alerts": collection["alert_count"],
        "imported_count": len(imported_ids),
        "duplicate_count": duplicate_count,
        "rejected_count": sum(
            rejection_counts.values()
        ),
        "rejection_counts": dict(rejection_counts),
        "imported_lab_events": imported_lab_events,
        "malformed_lines": collection["malformed_lines"],
        "invalid_alert_events": collection["invalid_alert_events"],
        "non_alert_events": collection["non_alert_events"],
        "imported_event_ids": imported_ids
    }


def main():

    parser = argparse.ArgumentParser(
        description="NETGUARD Suricata Database Importer"
    )

    parser.add_argument(
        "file",
        help="Path to an offline EVE JSON file"
    )

    args = parser.parse_args()

    init_db()

    with SessionLocal() as db:

        result = import_eve_file(
            db,
            args.file
        )

    print(
        json.dumps(result, indent=4)
    )


if __name__ == "__main__":
    main()
