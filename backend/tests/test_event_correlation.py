from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from app.correlation.event_correlation import (
    CorrelationEvent,
    correlate_events,
)


START = datetime(
    2025, 10, 10, 8, 0,
    tzinfo=timezone.utc,
)


def make_event(
    event_id,
    offset_seconds=0,
    *,
    source="manual_test",
    event_type="port_scan",
    severity="high",
    source_ip="192.168.50.20",
    destination_ip="192.168.50.10",
    dataset_key=None,
):

    return CorrelationEvent(
        event_id=event_id,
        source=source,
        event_type=event_type,
        severity=severity,
        source_ip=source_ip,
        destination_ip=destination_ip,
        detected_at=(
            START
            + timedelta(seconds=offset_seconds)
        ),
        dataset_key=dataset_key,
    )


def test_correlate_related_events():

    result = correlate_events([
        make_event(1, 10),
        make_event(
            2,
            60,
            event_type="authentication_failure",
            severity="medium",
        ),
    ])

    assert result["group_count"] == 1

    assert result["correlated_events"] == 2

    group = result["groups"][0]

    assert group.event_ids == (1, 2)

    assert group.event_count == 2

    assert group.highest_severity == "high"

    assert group.risk.risk_score == 68

    assert group.risk.is_test_data is True


def test_different_source_ips():

    result = correlate_events([
        make_event(1),
        make_event(
            2,
            source_ip="192.168.50.30",
        ),
    ])

    assert result["group_count"] == 0

    assert result["uncorrelated_events"] == 2


def test_window_boundary():

    result = correlate_events([
        make_event(1, 299),
        make_event(2, 300),
    ])

    assert result["group_count"] == 0


def test_different_sources_are_isolated():

    result = correlate_events([
        make_event(
            1,
            source="manual_test",
        ),
        make_event(
            2,
            source="suricata_eve_offline",
        ),
    ])

    assert result["group_count"] == 0


def test_lab_and_alert_scope_isolated():

    result = correlate_events([
        make_event(
            1,
            source="suricata_eve_offline",
            event_type="lab_validation",
        ),
        make_event(
            2,
            source="suricata_eve_offline",
            event_type="suspicious_connection",
        ),
    ])

    assert result["group_count"] == 0


def test_behavioral_dataset_isolation():

    source = "behavioral_anomaly_offline"

    result = correlate_events([
        make_event(
            1,
            source=source,
            dataset_key="manual_test",
        ),
        make_event(
            2,
            source=source,
            dataset_key="manual_test",
        ),
        make_event(
            3,
            source=source,
            dataset_key="synthetic_pcap",
        ),
        make_event(
            4,
            source=source,
        ),
    ])

    assert result["group_count"] == 1

    assert result["groups"][0].event_ids == (1, 2)

    assert result["skipped_counts"][
        "missing_behavioral_dataset"
    ] == 1

    assert result["uncorrelated_events"] == 1


def test_duplicate_event_removal():

    first = make_event(1)

    result = correlate_events([
        first,
        first,
        make_event(2),
    ])

    assert result["input_events"] == 3

    assert result["duplicate_events"] == 1

    assert result["correlated_events"] == 2

    assert result["groups"][0].risk.risk_score == 68


def test_conflicting_event_id():

    with pytest.raises(ValueError):

        correlate_events([
            make_event(1),
            make_event(
                1,
                severity="critical",
            ),
        ])


def test_missing_and_invalid_metadata():

    result = correlate_events([
        make_event(
            1,
            source_ip=None,
        ),
        make_event(
            2,
            source_ip="invalid",
        ),
        make_event(
            3,
            source="unknown_source",
        ),
    ])

    assert result["group_count"] == 0

    assert result["skipped_counts"][
        "missing_source_ip"
    ] == 1

    assert result["skipped_counts"][
        "invalid_event"
    ] == 1

    assert result["skipped_counts"][
        "unsupported_source"
    ] == 1


def test_naive_timestamp_rejected():

    event = replace(
        make_event(1),
        detected_at=START.replace(tzinfo=None),
    )

    result = correlate_events([event])

    assert result["eligible_events"] == 0

    assert result["skipped_counts"][
        "invalid_event"
    ] == 1


def test_group_risk_capped():

    events = [
        make_event(
            event_id,
            severity="critical",
        )
        for event_id in range(1, 8)
    ]

    result = correlate_events(events)

    group = result["groups"][0]

    assert group.event_count == 7

    assert group.risk.risk_score == 100

    assert group.risk.risk_level == "critical"

    assert group.risk.automatic_response_allowed is False


def test_deterministic_group_fingerprint():

    first = make_event(1, 10)

    second = make_event(2, 20)

    result_a = correlate_events([
        first,
        second,
    ])

    result_b = correlate_events([
        second,
        first,
    ])

    result_c = correlate_events([
        first,
        second,
        make_event(3, 30),
    ])

    assert result_a["groups"] == result_b["groups"]

    assert (
        result_a["groups"][0].fingerprint
        == result_c["groups"][0].fingerprint
    )

    assert result_c["groups"][0].event_count == 3


def test_utc_time_normalization():

    second = make_event(2, 30)

    second = replace(
        second,
        detected_at=second.detected_at.astimezone(
            timezone(timedelta(hours=7))
        ),
    )

    result = correlate_events([
        make_event(1),
        second,
    ])

    assert result["group_count"] == 1

    assert (
        result["groups"][0].window_start
        == START
    )


def test_invalid_correlation_settings():

    invalid_windows = [
        0,
        59,
        3601,
        True,
    ]

    for value in invalid_windows:

        with pytest.raises(ValueError):

            correlate_events(
                [],
                window_seconds=value,
            )

    for value in (0, 1, 101):

        with pytest.raises(ValueError):

            correlate_events(
                [],
                min_events=value,
            )


def test_minimum_group_size():

    events = [
        make_event(1),
        make_event(2),
    ]

    result = correlate_events(
        events,
        min_events=3,
    )

    assert result["group_count"] == 0

    assert result["uncorrelated_events"] == 2
