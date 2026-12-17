from fastapi import APIRouter, HTTPException

from app.collectors.bandwidth_monitor import (
    sample_bandwidth,
)


router = APIRouter(
    tags=["Traffic Monitoring"]
)


@router.get("/api/traffic/bandwidth")
def get_bandwidth():

    try:

        return sample_bandwidth()

    except (OSError, ValueError) as exc:

        raise HTTPException(
            status_code=503,
            detail="Bandwidth measurement unavailable",
        ) from exc