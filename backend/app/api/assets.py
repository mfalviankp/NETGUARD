from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Query,
    status,
)

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.asset import Asset
from app.schemas.asset import (
    AssetCreate,
    AssetResponse,
)


router = APIRouter(
    prefix="/api/assets",
    tags=["Network Assets"],
)


# Get all network assets
@router.get(
    "",
    response_model=list[AssetResponse],
)
def get_assets(
    offset: int = Query(default=0, ge=0),
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
):

    statement = (
        select(Asset)
        .order_by(Asset.id.desc())
        .offset(offset)
        .limit(limit)
    )

    assets = db.scalars(statement).all()

    return assets


# Get asset by ID
@router.get(
    "/{asset_id}",
    response_model=AssetResponse,
)
def get_asset(
    asset_id: int,
    db: Session = Depends(get_db),
):

    asset = db.get(Asset, asset_id)

    if asset is None:
        raise HTTPException(
            status_code=404,
            detail="Network asset not found",
        )

    return asset


# Register a network asset manually
@router.post(
    "",
    response_model=AssetResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_asset(
    asset_data: AssetCreate,
    db: Session = Depends(get_db),
):

    ip_address = str(asset_data.ip_address)

    existing_asset = db.scalar(
        select(Asset).where(
            Asset.ip_address == ip_address
        )
    )

    if existing_asset is not None:
        raise HTTPException(
            status_code=409,
            detail="IP address already registered",
        )

    asset = Asset(
        ip_address=ip_address,
        mac_address=(
            asset_data.mac_address.upper()
            if asset_data.mac_address
            else None
        ),
        hostname=asset_data.hostname,
        vendor=asset_data.vendor,
        device_type=asset_data.device_type,
        status="unknown",
        risk_score=None,
        source="manual",
    )

    db.add(asset)

    try:
        db.commit()

    except IntegrityError:
        db.rollback()

        raise HTTPException(
            status_code=409,
            detail="IP address already registered",
        )

    db.refresh(asset)

    return asset