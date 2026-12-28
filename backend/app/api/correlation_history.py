from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Path,
    Query,
)

from pydantic import IPvAnyAddress

from sqlalchemy import case, select, func
from sqlalchemy.orm import Session

from app.database.session import get_db

from app.models.correlation import (
    CorrelationRecord,
    IncidentRecommendationRecord,
)

from app.models.incident_correlation import IncidentCorrelationLink

from app.schemas.correlation import CorrelationSource

from app.schemas.correlation_history import (
    RiskLevel,
    RecommendationType,
    CorrelationHistoryPage,
    CorrelationGroupDetail,
    CorrelationSummary,
    RecommendationHistoryPage,
)


router = APIRouter(
    prefix="/api/correlation",
    tags=["Security Event Correlation"],
)


def latest_snapshot_condition():

    ranked = (
        select(
            CorrelationRecord.snapshot_id,
            func.row_number().over(
                partition_by=CorrelationRecord.fingerprint,
                order_by=(
                    CorrelationRecord.created_at.desc(),
                    CorrelationRecord.snapshot_id.desc(),
                ),
            ).label("position"),
        )
        .subquery()
    )

    return CorrelationRecord.snapshot_id.in_(
        select(ranked.c.snapshot_id)
        .where(ranked.c.position == 1)
    )


def build_filters(
    source,
    source_ip,
    risk_level,
    latest_only,
):

    conditions = []

    if source is not None:
        conditions.append(
            CorrelationRecord.source == source
        )

    if source_ip is not None:
        conditions.append(
            CorrelationRecord.source_ip == str(source_ip)
        )

    if risk_level is not None:
        conditions.append(
            CorrelationRecord.risk_level == risk_level
        )

    if latest_only:
        conditions.append(
            latest_snapshot_condition()
        )

    return conditions


def group_item(record, is_latest):

    return {
        "snapshot_id": record.snapshot_id,
        "fingerprint": record.fingerprint,
        "source": record.source,
        "dataset_key": record.dataset_key,
        "assessment_scope": record.assessment_scope,
        "source_ip": record.source_ip,
        "window_start": record.window_start,
        "window_end": record.window_end,
        "event_count": record.event_count,
        "event_types": record.details["event_types"],
        "risk_score": record.risk_score,
        "risk_level": record.risk_level,
        "created_at": record.created_at,
        "is_latest_saved": bool(is_latest),
    }


def recommendation_item(recommendation, group, is_latest, link=None):

    return {
        "correlation_snapshot_id": (
            recommendation.correlation_snapshot_id
        ),
        "recommendation_id": recommendation.recommendation_id,
        "recommendation_type": recommendation.recommendation_type,
        "review_status": (
            "incident_linked"
            if link is not None
            else recommendation.review_status
        ),
        "linked_incident_id": (
            link.incident_id
            if link is not None
            else None
        ),
        "linked_snapshot_id": (
            link.correlation_snapshot_id
            if link is not None
            else None
        ),
        "source": group.source,
        "source_ip": group.source_ip,
        "risk_score": recommendation.risk_score,
        "risk_level": recommendation.risk_level,
        "is_test_data": recommendation.is_test_data,
        "created_at": recommendation.created_at,
        "is_latest_saved": bool(is_latest),
        "details": recommendation.details,
    }


@router.get(
    "/groups",
    response_model=CorrelationHistoryPage,
)
def get_correlation_groups(
    source: CorrelationSource | None = None,
    source_ip: IPvAnyAddress | None = None,
    risk_level: RiskLevel | None = None,
    latest_only: bool = True,
    offset: int = Query(default=0, ge=0),
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
):

    conditions = build_filters(
        source, source_ip, risk_level, latest_only
    )

    total = db.scalar(
        select(func.count())
        .select_from(CorrelationRecord)
        .where(*conditions)
    )

    statement = (
        select(
            CorrelationRecord,
            latest_snapshot_condition().label("is_latest"),
        )
        .where(*conditions)
        .order_by(
            CorrelationRecord.created_at.desc(),
            CorrelationRecord.snapshot_id.desc(),
        )
        .offset(offset)
        .limit(limit)
    )

    records = db.execute(statement).all()

    return {
        "total": total or 0,
        "offset": offset,
        "limit": limit,
        "latest_only": latest_only,
        "items": [
            group_item(record, is_latest)
            for record, is_latest in records
        ],
    }


@router.get(
    "/summary",
    response_model=CorrelationSummary,
)
def get_correlation_summary(
    db: Session = Depends(get_db),
):

    total_snapshots = db.scalar(
        select(func.count())
        .select_from(CorrelationRecord)
    ) or 0

    total_groups = db.scalar(
        select(func.count(
            func.distinct(CorrelationRecord.fingerprint)
        ))
    ) or 0

    risk_counts = {
        "info": 0,
        "low": 0,
        "medium": 0,
        "high": 0,
        "critical": 0,
    }

    risk_statement = (
        select(
            CorrelationRecord.risk_level,
            func.count(),
        )
        .where(latest_snapshot_condition())
        .group_by(CorrelationRecord.risk_level)
    )

    for level, count in db.execute(risk_statement).all():
        risk_counts[level] = count

    total_recommendation_snapshots = db.scalar(
        select(func.count())
        .select_from(IncidentRecommendationRecord)
    ) or 0

    effective_review_status = case(
        (
            IncidentCorrelationLink.incident_id.is_not(None),
            "incident_linked",
        ),
        else_=IncidentRecommendationRecord.review_status,
    )

    recommendation_statement = (
        select(
            IncidentRecommendationRecord.is_test_data,
            effective_review_status,
            func.count(),
        )
        .select_from(IncidentRecommendationRecord)
        .join(
            CorrelationRecord,
            IncidentRecommendationRecord.correlation_snapshot_id
            == CorrelationRecord.snapshot_id,
        )
        .outerjoin(
            IncidentCorrelationLink,
            IncidentCorrelationLink.correlation_fingerprint
            == CorrelationRecord.fingerprint,
        )
        .where(latest_snapshot_condition())
        .group_by(
            IncidentRecommendationRecord.is_test_data,
            effective_review_status,
        )
    )

    lab_count = 0
    analyst_count = 0
    pending_count = 0

    for is_test, status, count in db.execute(
        recommendation_statement
    ).all():

        if is_test:
            lab_count += count
        else:
            analyst_count += count

        if status == "pending_review":
            pending_count += count

    return {
        "total_groups": total_groups,
        "total_snapshots": total_snapshots,
        "historical_snapshots": total_snapshots - total_groups,
        "latest_risk_level_counts": risk_counts,
        "total_recommendation_snapshots": (
            total_recommendation_snapshots
        ),
        "latest_recommendations": lab_count + analyst_count,
        "latest_lab_recommendations": lab_count,
        "latest_analyst_recommendations": analyst_count,
        "latest_pending_reviews": pending_count,
    }


@router.get(
    "/groups/{snapshot_id}",
    response_model=CorrelationGroupDetail,
)
def get_correlation_detail(
    snapshot_id: str = Path(pattern=r"^[a-f0-9]{64}$"),
    db: Session = Depends(get_db),
):

    statement = (
        select(
            CorrelationRecord,
            latest_snapshot_condition().label("is_latest"),
        )
        .where(CorrelationRecord.snapshot_id == snapshot_id)
    )

    row = db.execute(statement).one_or_none()

    if row is None:
        raise HTTPException(
            status_code=404,
            detail="Correlation snapshot not found",
        )

    record, is_latest = row

    recommendation = db.get(
        IncidentRecommendationRecord,
        snapshot_id,
    )

    link = db.scalar(
        select(IncidentCorrelationLink)
        .where(
            IncidentCorrelationLink.correlation_fingerprint
            == record.fingerprint
        )
    )

    return {
        **group_item(record, is_latest),
        "details": record.details,
        "recommendation": (
            recommendation_item(
                recommendation,
                record,
                is_latest,
                link,
            )
            if recommendation is not None
            else None
        ),
    }


@router.get(
    "/recommendations",
    response_model=RecommendationHistoryPage,
)
def get_recommendations(
    source: CorrelationSource | None = None,
    source_ip: IPvAnyAddress | None = None,
    risk_level: RiskLevel | None = None,
    recommendation_type: RecommendationType | None = None,
    latest_only: bool = True,
    offset: int = Query(default=0, ge=0),
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
):

    conditions = build_filters(
        source, source_ip, risk_level, latest_only
    )

    if recommendation_type is not None:
        conditions.append(
            IncidentRecommendationRecord.recommendation_type
            == recommendation_type
        )

    total = db.scalar(
        select(func.count())
        .select_from(IncidentRecommendationRecord)
        .join(
            CorrelationRecord,
            IncidentRecommendationRecord.correlation_snapshot_id
            == CorrelationRecord.snapshot_id,
        )
        .outerjoin(
            IncidentCorrelationLink,
            IncidentCorrelationLink.correlation_fingerprint
            == CorrelationRecord.fingerprint,
        )
        .where(*conditions)
    )

    statement = (
        select(
            IncidentRecommendationRecord,
            CorrelationRecord,
            latest_snapshot_condition().label("is_latest"),
            IncidentCorrelationLink,
        )
        .join(
            CorrelationRecord,
            IncidentRecommendationRecord.correlation_snapshot_id
            == CorrelationRecord.snapshot_id,
        )
        .outerjoin(
            IncidentCorrelationLink,
            IncidentCorrelationLink.correlation_fingerprint
            == CorrelationRecord.fingerprint,
        )
        .where(*conditions)
        .order_by(
            IncidentRecommendationRecord.created_at.desc(),
            IncidentRecommendationRecord.correlation_snapshot_id.desc(),
        )
        .offset(offset)
        .limit(limit)
    )

    records = db.execute(statement).all()

    return {
        "total": total or 0,
        "offset": offset,
        "limit": limit,
        "latest_only": latest_only,
        "items": [
            recommendation_item(recommendation, group, is_latest, link)
            for recommendation, group, is_latest, link in records
        ],
    }
