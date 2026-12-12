from datetime import datetime, timezone

from fastapi import FastAPI


app = FastAPI(
    title="NETGUARD API",
    description=(
        "Real-Time Network Intrusion Detection "
        "& Automated Threat Response System"
    ),
    version="0.1.0",
)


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
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@app.get("/api/system/info", tags=["System"])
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