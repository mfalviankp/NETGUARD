import logging

from contextlib import asynccontextmanager
from datetime import datetime, timezone

from fastapi import FastAPI, HTTPException
from sqlalchemy.exc import SQLAlchemyError

from app.database.session import (
    init_db,
    check_database,
    engine,
)

from app.api.assets import (
    router as assets_router,
)

from app.api.security_events import (
    router as security_events_router,
)

from app.api.traffic_flows import (
    router as traffic_flows_router,
)

from app.api.incidents import (
    router as incidents_router,
)

from app.api.network import (
    router as network_router,
)

from app.api.foundation import (
    router as foundation_router,
)


logger = logging.getLogger("uvicorn.error")

VERSION = "0.3.0"


# Application lifecycle

@asynccontextmanager
async def lifespan(app: FastAPI):

    init_db()

    logger.info(
        "NETGUARD database initialized successfully"
    )

    try:

        yield

    finally:

        engine.dispose()

        logger.info(
            "NETGUARD database connection closed"
        )


# FastAPI application

app = FastAPI(
    title="NETGUARD API",
    description=(
        "Real-Time Network Intrusion Detection "
        "& Automated Threat Response System"
    ),
    version=VERSION,
    lifespan=lifespan,
)


# Register API routers

for router in (
    assets_router,
    security_events_router,
    traffic_flows_router,
    incidents_router,
    network_router,
    foundation_router,
):

    app.include_router(router)


# Root endpoint

@app.get("/", tags=["System"])
def root():

    return {
        "application": "NETGUARD",
        "version": VERSION,
        "status": "running",
        "message": "Welcome to NETGUARD API",
    }


# Application health

@app.get("/api/health", tags=["System"])
def health_check():

    return {
        "status": "healthy",
        "service": "NETGUARD Backend",
        "version": VERSION,
        "environment": "development",
        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),
    }


# Database health

@app.get(
    "/api/database/health",
    tags=["Database"],
)
def database_health():

    try:

        if not check_database():

            raise HTTPException(
                status_code=503,
                detail="Database unavailable",
            )

        return {
            "status": "healthy",
            "database": "SQLite",
            "database_name": "netguard.db",
            "connection": "connected",
            "timestamp": datetime.now(
                timezone.utc
            ).isoformat(),
        }

    except SQLAlchemyError:

        logger.exception(
            "Database connection failed"
        )

        raise HTTPException(
            status_code=503,
            detail="Database connection failed",
        )


# System information

@app.get(
    "/api/system/info",
    tags=["System"],
)
def system_info():

    return {
        "application": "NETGUARD",
        "version": VERSION,

        "modules": {
            "network_discovery": "ready_lab_only",
            "traffic_monitoring": "not_initialized",
            "intrusion_detection": "not_initialized",
            "anomaly_detection": "not_initialized",
            "event_correlation": "not_initialized",
            "incident_management": "ready",
            "threat_intelligence": "indicator_api_ready",
            "firewall_response": "api_ready_dry_run",
        },

        "response_mode": "dry_run",
    }