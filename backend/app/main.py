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

from app.api.assets import router as assets_router

from app.api.security_events import (
    router as security_events_router,
)

from app.api.traffic_flows import (
    router as traffic_flows_router,
)


logger = logging.getLogger("uvicorn.error")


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


app = FastAPI(
    title="NETGUARD API",
    description=(
        "Real-Time Network Intrusion Detection "
        "& Automated Threat Response System"
    ),
    version="0.1.0",
    lifespan=lifespan,
)


# Register API routers

app.include_router(assets_router)

app.include_router(security_events_router)

app.include_router(traffic_flows_router)


@app.get("/", tags=["System"])
def root():

    return {
        "application": "NETGUARD",
        "version": "0.1.0",
        "status": "running",
        "message": "Welcome to NETGUARD API",
    }


@app.get("/api/health", tags=["System"])
def health_check():

    return {
        "status": "healthy",
        "service": "NETGUARD Backend",
        "version": "0.1.0",
        "environment": "development",
        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),
    }


@app.get(
    "/api/database/health",
    tags=["Database"],
)
def database_health():

    try:

        connected = check_database()

        if not connected:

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


@app.get(
    "/api/system/info",
    tags=["System"],
)
def system_info():

    return {
        "application": "NETGUARD",
        "version": "0.1.0",

        "modules": {
            "network_discovery": "not_initialized",
            "traffic_monitoring": "not_initialized",
            "intrusion_detection": "not_initialized",
            "anomaly_detection": "not_initialized",
            "event_correlation": "not_initialized",
            "incident_management": "not_initialized",
            "threat_intelligence": "not_initialized",
            "firewall_response": "not_initialized",
        },

        "response_mode": "dry_run",
    }