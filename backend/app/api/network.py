from threading import Lock
from typing import Literal
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict
from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.asset import Asset
from app.collectors import network_discovery as discovery
from app.collectors.network_interfaces import get_interfaces

router = APIRouter(prefix="/api/network", tags=["Network Discovery"])
_discovery_lock = Lock()


class DiscoveryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    cidr: Literal["192.168.50.0/24"] = "192.168.50.0/24"
    mode: Literal["synthetic", "active"] = "synthetic"


def local_interfaces():
    try:
        return get_interfaces()
    except (OSError, RuntimeError) as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.get("/interfaces")
def interfaces():
    return {"interfaces": local_interfaces(), "timestamp": datetime.now(timezone.utc).isoformat()}


@router.get("/configuration")
def configuration():
    items = local_interfaces()
    return {"interfaces": items, "lab": discovery.lab_readiness(items), "response_mode": "dry_run", "timestamp": datetime.now(timezone.utc).isoformat()}


@router.get("/assets/summary")
def asset_summary(db: Session = Depends(get_db)):
    status_counts = dict.fromkeys(["online", "offline", "unknown"], 0)
    source_counts = {}
    for key, count in db.execute(select(Asset.status, func.count(Asset.id)).group_by(Asset.status)):
        status_counts[key] = count
    for key, count in db.execute(select(Asset.source, func.count(Asset.id)).group_by(Asset.source)):
        source_counts[key] = count
    return {"total_assets": sum(status_counts.values()), "status_counts": status_counts, "source_counts": source_counts}


@router.post("/discovery")
def run_discovery(data: DiscoveryRequest, db: Session = Depends(get_db)):
    if not _discovery_lock.acquire(blocking=False):
        raise HTTPException(status_code=409, detail="Discovery is already running")
    try:
        if data.mode == "synthetic":
            hosts = discovery.synthetic_hosts()
            source = "synthetic"
        else:
            readiness = discovery.lab_readiness(local_interfaces())
            if not readiness["active_ready"]:
                raise HTTPException(status_code=409, detail=readiness["reason"])
            hosts = discovery.discover_hosts(readiness["interface"])
            source = "lab_discovery"
        return discovery.sync_assets(db, hosts, source)
    except (OSError, RuntimeError, SQLAlchemyError, ValueError) as exc:
        db.rollback()
        raise HTTPException(status_code=503, detail="Discovery failed; no asset changes were committed") from exc
    finally:
        _discovery_lock.release()
