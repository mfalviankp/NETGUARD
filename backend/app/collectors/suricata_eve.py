import argparse
import json

from pathlib import Path


MAX_FILE_BYTES = 8 * 1024 * 1024


def collect_eve_alerts(
    path: str | Path,
    max_bytes: int = MAX_FILE_BYTES
) -> dict:

    if max_bytes <= 0:
        raise ValueError(
            "Maximum file size must be positive"
        )

    file_path = Path(path)

    with file_path.open("rb") as file:
        content = file.read(max_bytes + 1)

    if len(content) > max_bytes:
        raise ValueError(
            "EVE file exceeds the configured size limit"
        )

    alerts = []

    total_lines = 0
    blank_lines = 0
    malformed_lines = 0
    non_alert_events = 0
    invalid_alert_events = 0

    for line in content.splitlines():

        total_lines += 1

        if not line.strip():

            blank_lines += 1

            continue

        try:

            event = json.loads(line)

        except (
            json.JSONDecodeError,
            UnicodeDecodeError,
            RecursionError
        ):

            malformed_lines += 1

            continue

        if not isinstance(event, dict):

            malformed_lines += 1

            continue

        event_type = event.get("event_type")

        if (
            not isinstance(event_type, str)
            or not event_type
        ):

            malformed_lines += 1

            continue

        if event_type != "alert":

            non_alert_events += 1

            continue

        alert = event.get("alert")

        if not isinstance(alert, dict) or not alert:

            invalid_alert_events += 1

            continue

        alerts.append(event)

    return {
        "source": "suricata_eve_offline",
        "total_lines": total_lines,
        "alert_count": len(alerts),
        "blank_lines": blank_lines,
        "malformed_lines": malformed_lines,
        "non_alert_events": non_alert_events,
        "invalid_alert_events": invalid_alert_events,
        "alerts": alerts
    }


def main():

    parser = argparse.ArgumentParser(
        description="NETGUARD Suricata EVE JSON Collector"
    )

    parser.add_argument(
        "file",
        help="Path to an offline EVE JSON file"
    )

    args = parser.parse_args()

    result = collect_eve_alerts(args.file)

    summary = {
        key: value
        for key, value in result.items()
        if key != "alerts"
    }

    print(json.dumps(summary, indent=4))


if __name__ == "__main__":

    main()
