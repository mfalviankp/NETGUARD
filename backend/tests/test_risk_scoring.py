import pytest

from app.correlation.risk_scoring import (
    RiskContext,
    calculate_risk_score,
    classify_risk_level,
)


def score(
    severity="high",
    source="suricata_eve_offline",
    event_type="suspicious_connection",
    context=None,
):

    return calculate_risk_score(
        severity=severity,
        source=source,
        event_type=event_type,
        context=context,
    )


def test_severity_weights():

    expected = {
        "info": 5,
        "low": 20,
        "medium": 40,
        "high": 65,
        "critical": 85,
    }

    for severity, points in expected.items():

        result = score(severity=severity)

        assert result.risk_score == points


def test_risk_level_boundaries():

    expected = {
        0: "info",
        19: "info",
        20: "low",
        39: "low",
        40: "medium",
        59: "medium",
        60: "high",
        79: "high",
        80: "critical",
        100: "critical",
    }

    for value, level in expected.items():

        assert classify_risk_level(value) == level


def test_related_event_weight():

    result = score(
        context=RiskContext(
            related_event_count=2,
        )
    )

    assert result.risk_score == 71

    capped = score(
        context=RiskContext(
            related_event_count=100,
        )
    )

    assert capped.risk_score == 80


def test_indicator_confidence():

    expected = {
        None: 65,
        49: 65,
        50: 73,
        79: 73,
        80: 80,
        100: 80,
    }

    for confidence, points in expected.items():

        result = score(
            context=RiskContext(
                matched_indicator_confidence=confidence,
            )
        )

        assert result.risk_score == points


def test_score_capped_at_100():

    result = score(
        severity="critical",
        context=RiskContext(
            related_event_count=10,
            matched_indicator_confidence=95,
        ),
    )

    assert result.uncapped_score == 115

    assert result.risk_score == 100

    assert result.risk_level == "critical"


def test_manual_test_scope():

    result = score(
        severity="critical",
        source="manual_test",
    )

    assert result.is_test_data is True

    assert result.assessment_scope == "lab_or_synthetic"


def test_behavioral_anomaly_scope():

    result = score(
        severity="low",
        source="behavioral_anomaly_offline",
        event_type="behavioral_anomaly",
    )

    assert result.is_test_data is True

    assert result.risk_score == 20


def test_lab_validation_scope():

    result = score(
        source="suricata_eve_offline",
        event_type="lab_validation",
    )

    assert result.is_test_data is True


def test_offline_and_unknown_origin():

    offline = score()

    unknown = score(
        source="unknown_source",
    )

    assert (
        offline.assessment_scope
        == "offline_alert_review"
    )

    assert (
        unknown.assessment_scope
        == "unverified_origin"
    )


def test_invalid_severity():

    with pytest.raises(ValueError):

        score(
            severity="invalid",
        )


def test_invalid_context():

    invalid = [
        {"related_event_count": -1},
        {"related_event_count": 1.5},
        {"related_event_count": True},
        {"matched_indicator_confidence": -1},
        {"matched_indicator_confidence": 101},
        {"matched_indicator_confidence": True},
    ]

    for values in invalid:

        with pytest.raises(ValueError):

            RiskContext(**values)


def test_deterministic_and_no_automatic_response():

    context = RiskContext(
        related_event_count=5,
        matched_indicator_confidence=100,
    )

    first = score(
        severity="critical",
        context=context,
    )

    second = score(
        severity="critical",
        context=context,
    )

    assert first == second

    assert first.automatic_response_allowed is False

    assert first.risk_score == 100

    assert sum(
        component.points
        for component in first.components
    ) == first.uncapped_score
