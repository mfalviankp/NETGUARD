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
from app.api.security_events import router as security_events_router
from app.api.traffic_flows import router as traffic_flows_router
from app.api.incidents import router as incidents_router
from app.api.incident_creation import router as incident_creation_router
from app.api.network import router as network_router
from app.api.foundation import router as foundation_router
from app.api.bandwidth import router as bandwidth_router
from app.api.connections import router as connections_router
from app.api.traffic_history import router as traffic_history_router
from app.api.traffic_stream import router as traffic_stream_router
from app.api.anomalies import router as anomalies_router
from app.api.correlation import router as correlation_router
from app.api.correlation_history import router as correlation_history_router
from app.collectors.telemetry_hub import TelemetryHub


logger = logging.getLogger("uvicorn.error")

VERSION = "0.3.0"


@asynccontextmanager
async def lifespan(app: FastAPI):

    init_db()

    app.state.traffic_telemetry = TelemetryHub(
        interval_seconds=2.0
    )

    logger.info("NETGUARD backend initialized")

    try:
        yield

    finally:
        await app.state.traffic_telemetry.stop()

        engine.dispose()

        logger.info("NETGUARD backend stopped")


app = FastAPI(
    title="NETGUARD API",

    description=(
        "Real-Time Network Intrusion Detection "
        "& Automated Threat Response System"
    ),

    version=VERSION,

    lifespan=lifespan,
)


# Register all API routers

app.include_router(assets_router)

app.include_router(security_events_router)

app.include_router(traffic_flows_router)

app.include_router(incidents_router)
app.include_router(incident_creation_router)

app.include_router(network_router)

app.include_router(foundation_router)

app.include_router(bandwidth_router)

app.include_router(connections_router)

app.include_router(traffic_history_router)
app.include_router(traffic_stream_router)
app.include_router(anomalies_router)
app.include_router(correlation_router)
app.include_router(correlation_history_router)


@app.get("/", tags=["System"])
def root():

    return {
        "application": "NETGUARD",
        "version": VERSION,
        "status": "running",
        "message": "Welcome to NETGUARD API",
    }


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


@app.get(
    "/api/system/info",
    tags=["System"],
)
def system_info():

    return {
        "application": "NETGUARD",
        "version": VERSION,

        "modules": {
            "network_discovery":
                "ready_lab_only",

            "traffic_monitoring":
                "real_time_monitoring_ready",

            "intrusion_detection":
                "suricata_offline_ingestion_ready",

            "anomaly_detection":
                "behavioral_offline_analysis_ready",

            "event_correlation":
                "offline_correlation_and_risk_scoring_ready",

            "incident_management":
                "ready",

            "threat_intelligence":
                "indicator_api_ready",

            "firewall_response":
                "api_ready_dry_run",
        },

        "response_mode": "dry_run",
    }
