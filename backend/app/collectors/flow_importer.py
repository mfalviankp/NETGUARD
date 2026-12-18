import argparse
import hashlib
import json
import tempfile

from datetime import datetime
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.collectors.flow_collector import (
    collect_pcap,
    MAX_FILE_SIZE,
)

from app.models.traffic_flow import TrafficFlow

from app.models.traffic_capture_import import (
    TrafficCaptureImport,
)


def import_result(
    record: TrafficCaptureImport,
    duplicate: bool,
) -> dict:

    return {
        "import_id": record.id,
        "sha256": record.sha256,
        "source": record.source,
        "duplicate": duplicate,
        "imported_flows": record.imported_flows,
        "accepted_packets": record.accepted_packets,
        "ignored_packets": record.ignored_packets,
        "total_bytes": record.total_bytes,
    }


def import_pcap(
    db: Session,
    file_path: str | Path,
    synthetic: bool = False,
) -> dict:

    path = Path(file_path)

    if not path.is_file():

        raise ValueError(
            "PCAP file not found"
        )

    if path.suffix.lower() not in {
        ".pcap",
        ".pcapng",
    }:

        raise ValueError(
            "Unsupported capture file extension"
        )

    with path.open("rb") as capture:

        content = capture.read(
            MAX_FILE_SIZE + 1
        )

    if len(content) > MAX_FILE_SIZE:

        raise ValueError(
            "Capture file exceeds the size limit"
        )

    digest = hashlib.sha256(
        content
    ).hexdigest()

    existing = db.scalar(
        select(TrafficCaptureImport).where(
            TrafficCaptureImport.sha256 == digest
        )
    )

    # Reject duplicate imports
    if existing is not None:

        return import_result(
            existing,
            duplicate=True,
        )

    # Parse the exact bytes used for the file hash.
    with tempfile.TemporaryDirectory() as directory:

        temporary_path = (
            Path(directory)
            / f"capture{path.suffix.lower()}"
        )

        temporary_path.write_bytes(
            content
        )

        result = collect_pcap(
            temporary_path,
            synthetic=synthetic,
        )

    if not result["flows"]:

        raise ValueError(
            "No supported laboratory traffic flows found"
        )

    record = TrafficCaptureImport(
        sha256=digest,
        source=result["source"],
        imported_flows=result["total_flows"],
        accepted_packets=result["accepted_packets"],
        ignored_packets=result["ignored_packets"],
        total_bytes=result["total_bytes"],
    )

    try:

        db.add(record)

        db.flush()

        for item in result["flows"]:

            flow = TrafficFlow(
                source_ip=item["source_ip"],
                destination_ip=item["destination_ip"],
                source_port=item["source_port"],
                destination_port=item["destination_port"],
                protocol=item["protocol"],
                bytes_count=item["bytes_count"],
                packets_count=item["packets_count"],

                started_at=datetime.fromisoformat(
                    item["started_at"]
                ),

                ended_at=datetime.fromisoformat(
                    item["ended_at"]
                ),

                source=result["source"],
            )

            db.add(flow)

        db.commit()

    except IntegrityError:

        db.rollback()

        existing = db.scalar(
            select(TrafficCaptureImport).where(
                TrafficCaptureImport.sha256 == digest
            )
        )

        if existing is not None:

            return import_result(
                existing,
                duplicate=True,
            )

        raise

    except Exception:

        db.rollback()

        raise

    db.refresh(record)

    return import_result(
        record,
        duplicate=False,
    )


def main():

    from app.database.session import (
        init_db,
        SessionLocal,
    )

    parser = argparse.ArgumentParser(
        description="NETGUARD Offline PCAP Importer"
    )

    parser.add_argument("file_path")

    parser.add_argument(
        "--synthetic",
        action="store_true",
    )

    args = parser.parse_args()

    init_db()

    with SessionLocal() as db:

        result = import_pcap(
            db,
            args.file_path,
            synthetic=args.synthetic,
        )

    print(
        json.dumps(
            result,
            indent=4,
        )
    )


if __name__ == "__main__":

    main()
