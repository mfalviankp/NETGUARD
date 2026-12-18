from datetime import datetime, timezone
from typing import Literal

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Query,
)

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.traffic_flow import TrafficFlow
from app.schemas.traffic_flow import TrafficFlowResponse


router = APIRouter(
    prefix="/api/traffic/history",
    tags=["Traffic History"],
)


TrafficSource = Literal[
    "manual_test",
    "synthetic_pcap",
    "offline_lab_pcap",
]


AggregationBucket = Literal[
    "hour",
    "day",
]


def build_filters(
    source: TrafficSource,
    start: datetime | None,
    end: datetime | None,
):

    for value in (start, end):

        if value is not None:

            if value.utcoffset() is None:

                raise HTTPException(
                    status_code=422,
                    detail="Timestamps must include a timezone",
                )

    if start is not None:

        start = start.astimezone(
            timezone.utc
        )

    if end is not None:

        end = end.astimezone(
            timezone.utc
        )

    if (
        start is not None
        and end is not None
        and start >= end
    ):

        raise HTTPException(
            status_code=422,
            detail="End must be after start",
        )

    conditions = [
        TrafficFlow.source == source
    ]

    if start is not None:

        conditions.append(
            TrafficFlow.started_at >= start
        )

    if end is not None:

        conditions.append(
            TrafficFlow.started_at < end
        )

    return conditions


@router.get(
    "",
    response_model=list[TrafficFlowResponse],
)
def get_traffic_history(

    source: TrafficSource = "offline_lab_pcap",

    start: datetime | None = None,

    end: datetime | None = None,

    offset: int = Query(
        default=0,
        ge=0,
    ),

    limit: int = Query(
        default=100,
        ge=1,
        le=500,
    ),

    db: Session = Depends(get_db),
):

    conditions = build_filters(
        source,
        start,
        end,
    )

    statement = (
        select(TrafficFlow)
        .where(*conditions)
        .order_by(
            TrafficFlow.started_at.desc(),
            TrafficFlow.id.desc(),
        )
        .offset(offset)
        .limit(limit)
    )

    return db.scalars(
        statement
    ).all()


@router.get("/summary")
def get_traffic_history_summary(

    source: TrafficSource = "offline_lab_pcap",

    start: datetime | None = None,

    end: datetime | None = None,

    bucket: AggregationBucket = "hour",

    db: Session = Depends(get_db),
):

    conditions = build_filters(
        source,
        start,
        end,
    )

    totals = db.execute(
        select(
            TrafficFlow.protocol,
            func.count(TrafficFlow.id),
            func.coalesce(
                func.sum(TrafficFlow.bytes_count),
                0,
            ),
            func.coalesce(
                func.sum(TrafficFlow.packets_count),
                0,
            ),
        )
        .where(*conditions)
        .group_by(TrafficFlow.protocol)
    ).all()

    protocols = {}

    for protocol, flows, byte_count, packets in totals:

        protocols[protocol] = {
            "flows": flows,
            "bytes": byte_count,
            "packets": packets,
        }

    date_format = (
        "%Y-%m-%dT%H:00:00Z"
        if bucket == "hour"
        else "%Y-%m-%dT00:00:00Z"
    )

    period = func.strftime(
        date_format,
        TrafficFlow.started_at,
    )

    rows = db.execute(
        select(
            period.label("period"),
            func.count(TrafficFlow.id),
            func.coalesce(
                func.sum(TrafficFlow.bytes_count),
                0,
            ),
            func.coalesce(
                func.sum(TrafficFlow.packets_count),
                0,
            ),
        )
        .where(*conditions)
        .group_by(period)
        .order_by(period.desc())
        .limit(501)
    ).all()

    series_truncated = len(rows) > 500

    series = [
        {
            "period": timestamp,
            "flows": flows,
            "bytes": byte_count,
            "packets": packets,
        }
        for timestamp, flows, byte_count, packets
        in reversed(rows[:500])
    ]

    return {
        "source": source,
        "bucket": bucket,
        "aggregation_basis": "flow_started_at_utc",

        "total_flows": sum(
            item["flows"]
            for item in protocols.values()
        ),

        "total_bytes": sum(
            item["bytes"]
            for item in protocols.values()
        ),

        "total_packets": sum(
            item["packets"]
            for item in protocols.values()
        ),

        "protocols": protocols,

        "series": series,

        "series_truncated": series_truncated,
    }
