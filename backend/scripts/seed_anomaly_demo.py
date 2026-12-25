import argparse
import json
import sqlite3
import tempfile

from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy import select

from app.database.session import (
    DATABASE_PATH,
    SessionLocal,
)

from app.models import (
    asset,
    security_event,
    traffic_flow,
    incident,
    foundation,
    traffic_capture_import,
    suricata_import,
    behavioral_anomaly,
)

from app.models.traffic_flow import TrafficFlow


START = datetime(
    2025, 10, 10, 8, 0,
    tzinfo=timezone.utc,
)

REFERENCE_CUTOFF = START + timedelta(minutes=10)

OBSERVATION_END = START + timedelta(minutes=12)

SOURCE = "manual_test"


def as_utc(value):

    if value is None:

        return None

    if value.tzinfo is None:

        return value.replace(
            tzinfo=timezone.utc,
        )

    return value.astimezone(
        timezone.utc,
    )


def generate_demo_flows():

    flows = []

    for minute in range(12):

        start = START + timedelta(minutes=minute)

        anomalous = minute == 11

        flows.append({
            "source_ip": "192.168.50.20",
            "destination_ip": "192.168.50.10",
            "source_port": 50000,
            "destination_port": 443,
            "protocol": "TCP",
            "bytes_count": (
                50000 if anomalous else 1024
            ),
            "packets_count": 10,
            "started_at": start,
            "ended_at": start + timedelta(seconds=5),
            "source": SOURCE,
        })

    return flows


def record_matches(record, expected):

    for key, value in expected.items():

        actual = getattr(record, key)

        if isinstance(value, datetime):

            actual = as_utc(actual)

        if actual != value:

            return False

    return True


def backup_database():

    backup_dir = (
        Path(tempfile.gettempdir())
        / "NETGUARD-backups"
    )

    backup_dir.mkdir(
        parents=True,
        exist_ok=True,
    )

    timestamp = datetime.now(
        timezone.utc
    ).strftime("%Y%m%dT%H%M%S%fZ")

    backup_path = (
        backup_dir
        / f"netguard-anomaly-{timestamp}.db"
    )

    with closing(
        sqlite3.connect(str(DATABASE_PATH))
    ) as source_db:

        with closing(
            sqlite3.connect(str(backup_path))
        ) as backup_db:

            source_db.backup(backup_db)

    return backup_path


def main():

    parser = argparse.ArgumentParser(
        description="NETGUARD synthetic anomaly demo",
    )

    parser.add_argument(
        "--apply",
        action="store_true",
        help="Insert synthetic laboratory records",
    )

    args = parser.parse_args()

    if not DATABASE_PATH.is_file():

        raise SystemExit(
            "NETGUARD database not found."
        )

    expected = generate_demo_flows()

    summary = {
        "source": SOURCE,
        "dataset": "synthetic_behavioral_demo",
        "reference_start": START.isoformat(),
        "reference_cutoff": REFERENCE_CUTOFF.isoformat(),
        "observation_end": OBSERVATION_END.isoformat(),
        "reference_windows": 10,
        "normal_observations": 1,
        "anomalous_observations": 1,
        "expected_flows": len(expected),
        "network_packets_transmitted": 0,
    }

    with SessionLocal() as db:

        existing = db.scalars(
            select(TrafficFlow)
            .where(
                TrafficFlow.source == SOURCE,
                TrafficFlow.started_at >= START,
                TrafficFlow.started_at < OBSERVATION_END,
            )
            .order_by(
                TrafficFlow.started_at,
                TrafficFlow.id,
            )
            .limit(len(expected) + 1)
        ).all()

        if existing:

            identical = (
                len(existing) == len(expected)
                and all(
                    record_matches(record, values)
                    for record, values in zip(
                        existing,
                        expected,
                    )
                )
            )

            if identical:

                summary["status"] = "already_seeded"

                summary["inserted_flows"] = 0

            else:

                raise SystemExit(
                    "Conflicting traffic records exist in "
                    "the demo range. No changes were made."
                )

        elif not args.apply:

            summary["status"] = "preview"

            summary["inserted_flows"] = 0

        else:

            db.rollback()

            backup_path = backup_database()

            try:

                db.add_all([
                    TrafficFlow(**values)
                    for values in expected
                ])

                db.commit()

            except Exception:

                db.rollback()

                raise

            summary["status"] = "seeded"

            summary["inserted_flows"] = len(expected)

            summary["database_backup"] = str(
                backup_path
            )

    print(
        json.dumps(
            summary,
            indent=4,
        )
    )


if __name__ == "__main__":

    main()
