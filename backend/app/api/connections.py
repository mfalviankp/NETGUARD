from typing import Literal

import psutil

from fastapi import (
    APIRouter,
    HTTPException,
    Query,
)

from app.collectors.connection_monitor import (
    collect_connections,
)

from app.collectors.protocol_classifier import (
    classify_snapshot,
)


router = APIRouter(
    tags=["Traffic Monitoring"]
)


Protocol = Literal["TCP", "UDP"]


@router.get("/api/traffic/connections")
def get_connections(

    protocol: Protocol | None = None,

    service: str | None = Query(
        default=None,
        min_length=1,
        max_length=40,
    ),

    offset: int = Query(
        default=0,
        ge=0,
    ),

    limit: int = Query(
        default=100,
        ge=1,
        le=500,
    ),
):

    try:

        raw_snapshot = collect_connections()

        snapshot = classify_snapshot(
            raw_snapshot
        )

    except (psutil.Error, OSError) as exc:

        raise HTTPException(
            status_code=503,

            detail=(
                "Local connection information "
                "unavailable"
            ),
        ) from exc

    connections = snapshot["connections"]

    # Filter transport protocol
    if protocol is not None:

        connections = [
            connection
            for connection in connections
            if connection["protocol"] == protocol
        ]

    # Filter service classification
    if service is not None:

        normalized_service = (
            service.strip().upper()
        )

        connections = [
            connection
            for connection in connections
            if connection["service"]
            == normalized_service
        ]

    matched_connections = len(
        connections
    )

    paginated_connections = connections[
        offset:offset + limit
    ]

    return {
        "source": snapshot["source"],

        "timestamp": snapshot["timestamp"],

        "total_connections": snapshot[
            "total_connections"
        ],

        "protocol_counts": snapshot[
            "protocol_counts"
        ],

        "status_counts": snapshot[
            "status_counts"
        ],

        "classification_method": snapshot[
            "classification_method"
        ],

        "service_counts": snapshot[
            "service_counts"
        ],

        "classification_counts": snapshot[
            "classification_counts"
        ],

        "matched_connections": (
            matched_connections
        ),

        "returned_connections": len(
            paginated_connections
        ),

        "offset": offset,

        "limit": limit,

        "connections": paginated_connections,
    }