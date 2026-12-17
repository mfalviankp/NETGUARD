import logging

from contextlib import asynccontextmanager
from datetime import datetime, timezone

from fastapi import FastAPI, HTTPException
from sqlalchemy.exc import SQLAlchemyError

# Database
from app.database.session import (
    init_db,
    check_database,
    engine,
)

# API Routers
from app.api.assets import router as assets_router
from app.api.security_events import router as security_events_router
from app.api.traffic_flows import router as traffic_flows_router
from app.api.incidents import router as incidents_router
from app.api.network import router as network_router
from app.api.foundation import router as foundation_router
from app.api.bandwidth import router as bandwidth_router


# ==========================================================
# APPLICATION CONFIGURATION
# ==========================================================

logger = logging.getLogger("uvicorn.error")

VERSION = "0.3.0"


# ==========================================================
# APPLICATION LIFESPAN
# ==========================================================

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


# ==========================================================
# FASTAPI INITIALIZATION
# ==========================================================

app = FastAPI(
    title="NETGUARD API",

    description=(
        "Real-Time Network Intrusion Detection "
        "& Automated Threat Response System"
    ),

    version=VERSION,

    lifespan=lifespan,
)


# ==========================================================
# REGISTER API ROUTERS
# ==========================================================

app.include_router(assets_router)

app.include_router(security_events_router)

app.include_router(traffic_flows_router)

app.include_router(incidents_router)

app.include_router(network_router)

app.include_router(foundation_router)

# Stage 4.2 - Bandwidth Monitoring
app.include_router(bandwidth_router)


# ==========================================================
# ROOT ENDPOINT
# ==========================================================

@app.get("/", tags=["System"])
def root():

    return {
        "application": "NETGUARD",

        "version": VERSION,

        "status": "running",

        "message": "Welcome to NETGUARD API",
    }


# ==========================================================
# BACKEND HEALTH CHECK
# ==========================================================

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


# ==========================================================
# DATABASE HEALTH CHECK
# ==========================================================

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

    except SQLAlchemyError as exc:

        logger.exception(
            "Database connection failed"
        )

        raise HTTPException(
            status_code=503,
            detail="Database connection failed",
        ) from exc


# ==========================================================
# SYSTEM INFORMATION
# ==========================================================

@app.get(
    "/api/system/info",
    tags=["System"],
)
def system_info():

    return {
        "application": "NETGUARD",

        "version": VERSION,

        "modules": {

            # Stage 3
            "network_discovery": "ready_lab_only",

            # Stage 4
            "traffic_monitoring": "bandwidth_api_ready",

            # Stage 5
            "intrusion_detection": "not_initialized",

            # Stage 6
            "anomaly_detection": "not_initialized",

            # Stage 7
            "event_correlation": "not_initialized",

            # Stage 2 & 8
            "incident_management": "ready",

            # Stage 2 & 12
            "threat_intelligence": "indicator_api_ready",

            # Stage 2 & 10
            "firewall_response": "api_ready_dry_run",
        },

        "response_mode": "dry_run",
    }