import pytest

from app.detection.anomaly_baseline import (
    build_baseline,
    evaluate_observation
)

HISTORY = [
    10, 11, 9, 10, 12,
    10, 9, 11, 10, 8
]

def create_baseline():

    return build_baseline(
        HISTORY,
        scale_floor=1.0
    )

def test_baseline_calculation():

    baseline = create_baseline()

    assert baseline.sample_count == 10

    assert baseline.median == 10.0

    assert baseline.mad == 1.0

    assert baseline.robust_scale == pytest.approx(
        1.4826
    )

    assert baseline.upper_threshold == pytest.approx(
        15.1891
    )

def test_normal_observation():

    result = evaluate_observation(
        11,
        create_baseline()
    )

    assert result.status == "normal"

def test_anomalous_observation():

    result = evaluate_observation(
        25,
        create_baseline()
    )

    assert result.status == "anomalous"

    assert result.anomaly_score > 3.5

def test_threshold_boundary():

    baseline = create_baseline()

    result = evaluate_observation(
        baseline.upper_threshold,
        baseline
    )

    assert result.status == "normal"

def test_insufficient_data():

    baseline = build_baseline(
        [10, 11, 12],
        scale_floor=1.0
    )

    assert baseline is None

    result = evaluate_observation(
        25,
        baseline
    )

    assert result.status == "insufficient_data"

    assert result.anomaly_score is None

def test_constant_baseline():

    baseline = build_baseline(
        [10] * 10,
        scale_floor=1.0
    )

    assert baseline.mad == 0

    assert baseline.robust_scale == 1.0

    assert baseline.upper_threshold == 13.5

    result = evaluate_observation(
        20,
        baseline
    )

    assert result.status == "anomalous"

def test_baseline_robustness():

    baseline = build_baseline(
        [10] * 9 + [1000],
        scale_floor=1.0
    )

    assert baseline.median == 10.0

    assert baseline.upper_threshold == 13.5

def test_lower_observation():

    result = evaluate_observation(
        2,
        create_baseline()
    )

    assert result.status == "normal"

    assert result.anomaly_score < 0

@pytest.mark.parametrize(
    "invalid",
    [
        -1,
        float("nan"),
        float("inf"),
        True,
        "10"
    ]
)
def test_invalid_samples(invalid):

    with pytest.raises(ValueError):

        build_baseline(
            [10] * 9 + [invalid],
            scale_floor=1.0
        )

@pytest.mark.parametrize(
    "options",
    [
        {"scale_floor": 0},
        {"scale_floor": 1, "multiplier": 0},
        {"scale_floor": 1, "min_samples": 2}
    ]
)
def test_invalid_configuration(options):

    with pytest.raises(ValueError):

        build_baseline(
            HISTORY,
            **options
        )

def test_invalid_observation():

    with pytest.raises(ValueError):

        evaluate_observation(
            -5,
            create_baseline()
        )
