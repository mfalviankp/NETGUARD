from fastapi import APIRouter, Depends, HTTPException, Query, status as http_status
from sqlalchemy import or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from app.database.session import get_db
from app.models.asset import Asset
from app.schemas.asset import AssetCreate, AssetResponse

router = APIRouter(prefix="/api/assets", tags=["Network Assets"])


@router.get("", response_model=list[AssetResponse])
def get_assets(
    offset: int = Query(default=0, ge=0),
    limit: int = Query(default=100, ge=1, le=500),
    q: str | None = Query(default=None, max_length=255),
    status: str | None = Query(default=None, max_length=20),
    source: str | None = Query(default=None, max_length=50),
    db: Session = Depends(get_db),
):
    statement = select(Asset)
    if q:
        statement = statement.where(or_(Asset.ip_address.contains(q, autoescape=True), Asset.hostname.icontains(q, autoescape=True), Asset.mac_address.icontains(q, autoescape=True)))
    if status:
        statement = statement.where(Asset.status == status)
    if source:
        statement = statement.where(Asset.source == source)
    return db.scalars(statement.order_by(Asset.id.desc()).offset(offset).limit(limit)).all()


@router.get("/{asset_id}", response_model=AssetResponse)
def get_asset(asset_id: int, db: Session = Depends(get_db)):
    asset = db.get(Asset, asset_id)
    if asset is None:
        raise HTTPException(status_code=404, detail="Network asset not found")
    return asset


@router.post("", response_model=AssetResponse, status_code=http_status.HTTP_201_CREATED)
def create_asset(asset_data: AssetCreate, db: Session = Depends(get_db)):
    ip_address = str(asset_data.ip_address)
    if db.scalar(select(Asset).where(Asset.ip_address == ip_address)) is not None:
        raise HTTPException(status_code=409, detail="IP address already registered")
    asset = Asset(
        ip_address=ip_address,
        mac_address=asset_data.mac_address.upper() if asset_data.mac_address else None,
        hostname=asset_data.hostname, vendor=asset_data.vendor,
        device_type=asset_data.device_type, status="unknown", risk_score=None, source="manual",
    )
    db.add(asset)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="IP address already registered")
    db.refresh(asset)
    return asset
