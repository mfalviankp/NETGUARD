from datetime import timezone

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Query,
    status,
)

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database.session import get_db

from app.models.traffic_flow import TrafficFlow

from app.schemas.traffic_flow import (
    Protocol,
    TrafficFlowCreate,
    TrafficFlowResponse,
)


router = APIRouter(
    prefix="/api/traffic/flows",
    tags=["Traffic Flows"],
)


@router.get(
    "",
    response_model=list[TrafficFlowResponse],
)
def get_traffic_flows(
    protocol: Protocol | None = None,
    offset: int = Query(default=0, ge=0),
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
):

    statement = select(TrafficFlow)

    if protocol is not None:

        statement = statement.where(
            TrafficFlow.protocol == protocol
        )

    statement = (
        statement
        .order_by(
            TrafficFlow.started_at.desc(),
            TrafficFlow.id.desc(),
        )
        .offset(offset)
        .limit(limit)
    )

    return db.scalars(statement).all()


@router.get("/summary")
def get_traffic_summary(
    db: Session = Depends(get_db),
):

    statement = select(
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

    total_flows, total_bytes, total_packets = (
        db.execute(statement).one()
    )

    protocol_statement = (
        select(
            TrafficFlow.protocol,
            func.count(TrafficFlow.id),
        )
        .group_by(TrafficFlow.protocol)
    )

    protocol_results = db.execute(
        protocol_statement
    ).all()

    protocol_counts = {
        "TCP": 0,
        "UDP": 0,
        "ICMP": 0,
        "ICMPV6": 0,
        "OTHER": 0,
    }

    for protocol, count in protocol_results:

        protocol_counts[protocol] = count

    return {
        "total_flows": total_flows,
        "total_bytes": total_bytes,
        "total_packets": total_packets,
        "total_megabytes": round(
            total_bytes / 1_000_000,
            6,
        ),
        "protocol_counts": protocol_counts,
    }


@router.get(
    "/{flow_id}",
    response_model=TrafficFlowResponse,
)
def get_traffic_flow(
    flow_id: int,
    db: Session = Depends(get_db),
):

    flow = db.get(
        TrafficFlow,
        flow_id,
    )

    if flow is None:

        raise HTTPException(
            status_code=404,
            detail="Traffic flow not found",
        )

    return flow


@router.post(
    "",
    response_model=TrafficFlowResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_traffic_flow(
    flow_data: TrafficFlowCreate,
    db: Session = Depends(get_db),
):

    flow = TrafficFlow(
        source_ip=str(flow_data.source_ip),
        destination_ip=str(
            flow_data.destination_ip
        ),
        source_port=flow_data.source_port,
        destination_port=flow_data.destination_port,
        protocol=flow_data.protocol,
        bytes_count=flow_data.bytes_count,
        packets_count=flow_data.packets_count,
        started_at=flow_data.started_at.astimezone(
            timezone.utc
        ),
        ended_at=flow_data.ended_at.astimezone(
            timezone.utc
        ),
        source="manual_test",
    )

    db.add(flow)
    db.commit()
    db.refresh(flow)

    return flow