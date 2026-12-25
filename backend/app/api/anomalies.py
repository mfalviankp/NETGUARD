from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Query,
)

from pydantic import IPvAnyAddress

from sqlalchemy import select, func
from sqlalchemy.orm import Session

from app.database.session import get_db

from app.models.behavioral_anomaly import BehavioralAnomaly
from app.models.security_event import SecurityEvent

from app.schemas.anomaly_analysis import (
    AnomalyAnalysisRequest,
)

from app.schemas.anomaly_history import (
    TrafficSource,
    AnomalyHistoryItem,
    AnomalyHistoryPage,
    AnomalyHistorySummary,
)

from app.detection.anomaly_analysis import (
    analyze_offline_traffic,
    AnalysisLimitError,
)


router = APIRouter(
    prefix="/api/anomalies",
    tags=["Behavioral Anomaly Detection"],
)


def create_history_item(
    anomaly: BehavioralAnomaly,
    event: SecurityEvent,
) -> AnomalyHistoryItem:

    return AnomalyHistoryItem(
        security_event_id=event.id,
        fingerprint=anomaly.fingerprint,
        title=event.title,
        description=event.description,
        severity=event.severity,
        status=event.status,
        source=event.source,
        source_ip=event.source_ip,
        traffic_source=anomaly.traffic_source,
        window_start=anomaly.window_start,
        window_end=anomaly.window_end,
        baseline_sample_count=(
            anomaly.baseline_sample_count
        ),
        findings=anomaly.findings,
        detected_at=event.detected_at,
        imported_at=anomaly.imported_at,
    )


def build_filters(
    traffic_source: TrafficSource | None,
    source_ip: IPvAnyAddress | None,
):

    conditions = []

    if traffic_source is not None:

        conditions.append(
            BehavioralAnomaly.traffic_source
            == traffic_source
        )

    if source_ip is not None:

        conditions.append(
            SecurityEvent.source_ip
            == str(source_ip)
        )

    return conditions


@router.post("/analyze")
def analyze_traffic(
    request: AnomalyAnalysisRequest,
    db: Session = Depends(get_db),
):

    try:

        return analyze_offline_traffic(
            db,
            request,
        )

    except AnalysisLimitError as exc:

        raise HTTPException(
            status_code=422,
            detail=str(exc),
        ) from exc


@router.get(
    "",
    response_model=AnomalyHistoryPage,
)
def get_anomaly_history(
    traffic_source: TrafficSource | None = None,
    source_ip: IPvAnyAddress | None = None,
    offset: int = Query(default=0, ge=0),
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
):

    conditions = build_filters(
        traffic_source,
        source_ip,
    )

    total = db.scalar(
        select(func.count())
        .select_from(BehavioralAnomaly)
        .join(
            SecurityEvent,
            BehavioralAnomaly.security_event_id
            == SecurityEvent.id,
        )
        .where(*conditions)
    )

    statement = (
        select(
            BehavioralAnomaly,
            SecurityEvent,
        )
        .join(
            SecurityEvent,
            BehavioralAnomaly.security_event_id
            == SecurityEvent.id,
        )
        .where(*conditions)
        .order_by(
            BehavioralAnomaly.window_end.desc(),
            SecurityEvent.id.desc(),
        )
        .offset(offset)
        .limit(limit)
    )

    records = db.execute(statement).all()

    return AnomalyHistoryPage(
        total=total or 0,
        offset=offset,
        limit=limit,
        items=[
            create_history_item(anomaly, event)
            for anomaly, event in records
        ],
    )


@router.get(
    "/summary",
    response_model=AnomalyHistorySummary,
)
def get_anomaly_summary(
    traffic_source: TrafficSource | None = None,
    source_ip: IPvAnyAddress | None = None,
    db: Session = Depends(get_db),
):

    conditions = build_filters(
        traffic_source,
        source_ip,
    )

    statement = (
        select(
            func.count(),
            func.count(
                func.distinct(
                    SecurityEvent.source_ip
                )
            ),
            func.max(
                SecurityEvent.detected_at
            ),
        )
        .select_from(BehavioralAnomaly)
        .join(
            SecurityEvent,
            BehavioralAnomaly.security_event_id
            == SecurityEvent.id,
        )
        .where(*conditions)
    )

    total, affected_ips, latest = (
        db.execute(statement).one()
    )

    source_statement = (
        select(
            BehavioralAnomaly.traffic_source,
            func.count(),
        )
        .select_from(BehavioralAnomaly)
        .join(
            SecurityEvent,
            BehavioralAnomaly.security_event_id
            == SecurityEvent.id,
        )
        .where(*conditions)
        .group_by(
            BehavioralAnomaly.traffic_source
        )
    )

    source_counts = {
        "manual_test": 0,
        "synthetic_pcap": 0,
    }

    for source, count in db.execute(
        source_statement
    ).all():

        source_counts[source] = count

    return AnomalyHistorySummary(
        total_anomalies=total,
        affected_source_ips=affected_ips,
        traffic_source_counts=source_counts,
        latest_detected_at=latest,
    )


@router.get(
    "/{event_id}",
    response_model=AnomalyHistoryItem,
)
def get_anomaly_detail(
    event_id: int,
    db: Session = Depends(get_db),
):

    statement = (
        select(
            BehavioralAnomaly,
            SecurityEvent,
        )
        .join(
            SecurityEvent,
            BehavioralAnomaly.security_event_id
            == SecurityEvent.id,
        )
        .where(
            BehavioralAnomaly.security_event_id
            == event_id
        )
    )

    record = db.execute(
        statement
    ).one_or_none()

    if record is None:

        raise HTTPException(
            status_code=404,
            detail="Behavioral anomaly not found",
        )

    anomaly, event = record

    return create_history_item(
        anomaly,
        event,
    )
