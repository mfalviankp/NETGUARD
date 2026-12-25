from dataclasses import dataclass


SEVERITY_WEIGHTS = {
    "info": 5,
    "low": 20,
    "medium": 40,
    "high": 65,
    "critical": 85,
}


@dataclass(frozen=True)
class RiskContext:

    related_event_count: int = 0

    matched_indicator_confidence: int | None = None

    def __post_init__(self):

        if (
            type(self.related_event_count) is not int
            or self.related_event_count < 0
        ):
            raise ValueError(
                "Related event count must be a non-negative integer"
            )

        confidence = self.matched_indicator_confidence

        if confidence is not None:

            if (
                type(confidence) is not int
                or not 0 <= confidence <= 100
            ):
                raise ValueError(
                    "Indicator confidence must be between 0 and 100"
                )


@dataclass(frozen=True)
class RiskComponent:

    name: str

    points: int

    description: str


@dataclass(frozen=True)
class RiskScoreResult:

    risk_score: int

    risk_level: str

    uncapped_score: int

    assessment_scope: str

    is_test_data: bool

    components: tuple[RiskComponent, ...]

    automatic_response_allowed: bool = False


def classify_risk_level(score: int) -> str:

    if (
        type(score) is not int
        or not 0 <= score <= 100
    ):
        raise ValueError(
            "Risk score must be between 0 and 100"
        )

    if score >= 80:
        return "critical"

    if score >= 60:
        return "high"

    if score >= 40:
        return "medium"

    if score >= 20:
        return "low"

    return "info"


def classify_assessment_scope(
    source: str,
    event_type: str,
) -> str:

    if event_type == "lab_validation":

        return "lab_or_synthetic"

    if source in {
        "manual_test",
        "synthetic_pcap",
        "behavioral_anomaly_offline",
    }:

        return "lab_or_synthetic"

    if source == "suricata_eve_offline":

        return "offline_alert_review"

    return "unverified_origin"


def calculate_risk_score(
    *,
    severity: str,
    source: str,
    event_type: str,
    context: RiskContext | None = None,
) -> RiskScoreResult:

    if severity not in SEVERITY_WEIGHTS:

        raise ValueError(
            "Unsupported security event severity"
        )

    if not isinstance(source, str) or not source.strip():

        raise ValueError(
            "Security event source is required"
        )

    if (
        not isinstance(event_type, str)
        or not event_type.strip()
    ):

        raise ValueError(
            "Security event type is required"
        )

    if context is None:

        context = RiskContext()

    severity_points = SEVERITY_WEIGHTS[severity]

    correlation_points = min(
        context.related_event_count * 3,
        15,
    )

    confidence = context.matched_indicator_confidence

    if confidence is None:

        intelligence_points = 0

    elif confidence >= 80:

        intelligence_points = 15

    elif confidence >= 50:

        intelligence_points = 8

    else:

        intelligence_points = 0

    components = (
        RiskComponent(
            name="event_severity",
            points=severity_points,
            description=(
                f"Assigned severity: {severity}"
            ),
        ),
        RiskComponent(
            name="related_events",
            points=correlation_points,
            description=(
                f"Distinct related events: "
                f"{context.related_event_count}"
            ),
        ),
        RiskComponent(
            name="threat_intelligence",
            points=intelligence_points,
            description=(
                "Matched indicator confidence: "
                f"{confidence}"
                if confidence is not None
                else "No matched indicator"
            ),
        ),
    )

    uncapped_score = sum(
        component.points
        for component in components
    )

    final_score = min(
        uncapped_score,
        100,
    )

    scope = classify_assessment_scope(
        source,
        event_type,
    )

    return RiskScoreResult(
        risk_score=final_score,
        risk_level=classify_risk_level(
            final_score
        ),
        uncapped_score=uncapped_score,
        assessment_scope=scope,
        is_test_data=(
            scope == "lab_or_synthetic"
        ),
        components=components,
        automatic_response_allowed=False,
    )
