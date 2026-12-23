import json

import pytest

from app.collectors.suricata_eve import collect_eve_alerts


def create_alert():

    return {
        "timestamp": "2025-10-09T15:53:20.000000+0700",
        "event_type": "alert",
        "src_ip": "192.168.50.20",
        "dest_ip": "192.168.50.10",
        "proto": "ICMP",
        "alert": {
            "signature_id": 1000101,
            "signature": "NETGUARD LAB ICMP Echo Request",
            "severity": 3
        }
    }


def write_events(path, events):

    content = "\n".join(
        json.dumps(event)
        for event in events
    )

    path.write_text(
        content + "\n",
        encoding="utf-8"
    )


def test_collect_mixed_events(tmp_path):

    path = tmp_path / "eve.json"

    write_events(
        path,
        [
            create_alert(),
            {"event_type": "flow"},
            {"event_type": "stats"},
            {"event_type": "dns"}
        ]
    )

    original = path.read_bytes()

    result = collect_eve_alerts(path)

    assert result["total_lines"] == 4
    assert result["alert_count"] == 1
    assert result["non_alert_events"] == 3
    assert result["malformed_lines"] == 0

    assert result["alerts"][0]["alert"][
        "signature_id"
    ] == 1000101

    assert path.read_bytes() == original


def test_empty_file(tmp_path):

    path = tmp_path / "eve.json"

    path.write_text("", encoding="utf-8")

    result = collect_eve_alerts(path)

    assert result["total_lines"] == 0
    assert result["alert_count"] == 0
    assert result["alerts"] == []


def test_malformed_lines(tmp_path):

    path = tmp_path / "eve.json"

    path.write_bytes(
        b'invalid json\n'
        b'[]\n'
        b'{"something": 1}\n'
        b'\xff\n'
    )

    result = collect_eve_alerts(path)

    assert result["total_lines"] == 4
    assert result["malformed_lines"] == 4
    assert result["alert_count"] == 0


def test_invalid_alert_events(tmp_path):

    path = tmp_path / "eve.json"

    write_events(
        path,
        [
            {"event_type": "alert"},
            {"event_type": "alert", "alert": None},
            {"event_type": "alert", "alert": {}}
        ]
    )

    result = collect_eve_alerts(path)

    assert result["invalid_alert_events"] == 3
    assert result["alert_count"] == 0


def test_blank_lines_and_crlf(tmp_path):

    path = tmp_path / "eve.json"

    event = json.dumps(
        create_alert()
    ).encode("utf-8")

    path.write_bytes(
        b"\r\n" + event + b"\r\n"
    )

    result = collect_eve_alerts(path)

    assert result["total_lines"] == 2
    assert result["blank_lines"] == 1
    assert result["alert_count"] == 1


def test_missing_file(tmp_path):

    path = tmp_path / "missing.json"

    with pytest.raises(FileNotFoundError):

        collect_eve_alerts(path)


def test_file_size_limit(tmp_path):

    path = tmp_path / "eve.json"

    path.write_bytes(b"x" * 17)

    with pytest.raises(
        ValueError,
        match="size limit"
    ):

        collect_eve_alerts(
            path,
            max_bytes=16
        )
