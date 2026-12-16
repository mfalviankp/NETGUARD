import pytest

from fastapi.testclient import TestClient

from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.main import app
from app.database.base import Base
from app.database.session import get_db


@pytest.fixture
def client():

    test_engine = create_engine(
        "sqlite://",
        connect_args={
            "check_same_thread": False,
        },
        poolclass=StaticPool,
    )

    @event.listens_for(test_engine, "connect")
    def enable_foreign_keys(connection, _record):

        cursor = connection.cursor()

        try:
            cursor.execute("PRAGMA foreign_keys=ON")
        finally:
            cursor.close()

    TestingSessionLocal = sessionmaker(
        bind=test_engine,
        autoflush=False,
        autocommit=False,
    )

    Base.metadata.create_all(bind=test_engine)

    def override_get_db():

        db = TestingSessionLocal()

        try:
            yield db
        finally:
            db.close()

    previous_overrides = app.dependency_overrides.copy()

    app.dependency_overrides[get_db] = override_get_db

    test_client = TestClient(app)

    try:
        yield test_client

    finally:

        test_client.close()

        app.dependency_overrides.clear()

        app.dependency_overrides.update(
            previous_overrides
        )

        test_engine.dispose()


# Helper: Create synthetic firewall policy

def create_test_policy(client):

    response = client.post(
        "/api/firewall/rules",
        json={
            "name": "LAB Test Block Policy",
            "action": "block",
            "ip_address": "192.0.2.10",
            "protocol": "any",
            "enabled": True,
        },
    )

    assert response.status_code == 201

    return response.json()


# TEST 1: Firewall policy creation

def test_create_firewall_policy(client):

    policy = create_test_policy(client)

    assert policy["name"] == "LAB Test Block Policy"
    assert policy["action"] == "block"
    assert policy["ip_address"] == "192.0.2.10"
    assert policy["enabled"] is True

    response = client.get("/api/firewall/rules")

    assert response.status_code == 200
    assert len(response.json()) == 1


# TEST 2: Duplicate policy protection

def test_duplicate_firewall_policy(client):

    create_test_policy(client)

    response = client.post(
        "/api/firewall/rules",
        json={
            "name": "LAB Test Block Policy",
            "action": "block",
            "ip_address": "192.0.2.10",
            "protocol": "any",
        },
    )

    assert response.status_code == 409


# TEST 3: Invalid firewall policy

def test_invalid_firewall_policy(client):

    response = client.post(
        "/api/firewall/rules",
        json={
            "name": "Invalid Test Policy",
            "action": "block",
            "ip_address": "invalid-ip",
            "protocol": "any",
        },
    )

    assert response.status_code == 422


# TEST 4: Enable and disable policy

def test_disable_firewall_policy(client):

    policy = create_test_policy(client)

    response = client.patch(
        f"/api/firewall/rules/{policy['id']}",
        json={
            "enabled": False,
        },
    )

    assert response.status_code == 200
    assert response.json()["enabled"] is False


# TEST 5: Simulated response action

def test_response_action_dry_run(client):

    policy = create_test_policy(client)

    response = client.post(
        "/api/response/actions",
        json={
            "policy_id": policy["id"],
            "action": "block_ip",
            "target_ip": "192.0.2.10",
            "reason": "Synthetic automated test",
        },
    )

    assert response.status_code == 201

    action = response.json()

    assert action["mode"] == "dry_run"
    assert action["status"] == "simulated"
    assert action["target_ip"] == "192.0.2.10"

    response = client.get("/api/response/actions")

    assert response.status_code == 200
    assert len(response.json()) == 1


# TEST 6: Reject disabled policy response

def test_response_rejects_disabled_policy(client):

    policy = create_test_policy(client)

    client.patch(
        f"/api/firewall/rules/{policy['id']}",
        json={
            "enabled": False,
        },
    )

    response = client.post(
        "/api/response/actions",
        json={
            "policy_id": policy["id"],
            "action": "block_ip",
            "target_ip": "192.0.2.10",
        },
    )

    assert response.status_code == 409


# TEST 7: Reject mismatched target

def test_response_policy_target_mismatch(client):

    policy = create_test_policy(client)

    response = client.post(
        "/api/response/actions",
        json={
            "policy_id": policy["id"],
            "action": "block_ip",
            "target_ip": "192.0.2.20",
        },
    )

    assert response.status_code == 422


# TEST 8: Reject live response mode

def test_response_rejects_live_mode(client):

    response = client.post(
        "/api/response/actions",
        json={
            "action": "block_ip",
            "target_ip": "192.0.2.10",
            "mode": "live",
        },
    )

    assert response.status_code == 422


# TEST 9: Audit log generation

def test_audit_log_generation(client):

    policy = create_test_policy(client)

    response = client.post(
        "/api/response/actions",
        json={
            "policy_id": policy["id"],
            "action": "block_ip",
            "target_ip": "192.0.2.10",
        },
    )

    assert response.status_code == 201

    response = client.get("/api/logs")

    assert response.status_code == 200

    logs = response.json()

    actions = {
        log["action"]
        for log in logs
    }

    assert "policy.created" in actions
    assert "response.simulated" in actions


# TEST 10: Asset audit logging

def test_asset_audit_logging(client):

    response = client.post(
        "/api/assets",
        json={
            "ip_address": "192.0.2.30",
            "hostname": "audit-test-device",
            "device_type": "server",
        },
    )

    assert response.status_code == 201

    asset_id = response.json()["id"]

    response = client.get(
        "/api/logs",
        params={
            "resource_type": "asset",
        },
    )

    assert response.status_code == 200

    assert any(
        log["action"] == "asset.created"
        and log["resource_id"] == asset_id
        for log in response.json()
    )


# TEST 11: Threat indicator creation

def test_create_threat_indicator(client):

    response = client.post(
        "/api/threat-intelligence/indicators",
        json={
            "indicator_type": "ip",
            "value": "192.0.2.50",
            "reputation": "suspicious",
            "confidence": 80,
            "source": "synthetic_test",
            "description": "Laboratory test indicator",
        },
    )

    assert response.status_code == 201

    indicator = response.json()

    assert indicator["indicator_type"] == "ip"
    assert indicator["confidence"] == 80
    assert indicator["reputation"] == "suspicious"

    response = client.get(
        "/api/threat-intelligence/indicators"
    )

    assert response.status_code == 200
    assert len(response.json()) == 1


# TEST 12: Duplicate indicator protection

def test_duplicate_threat_indicator(client):

    data = {
        "indicator_type": "ip",
        "value": "192.0.2.50",
        "reputation": "suspicious",
        "confidence": 80,
    }

    first_response = client.post(
        "/api/threat-intelligence/indicators",
        json=data,
    )

    assert first_response.status_code == 201

    second_response = client.post(
        "/api/threat-intelligence/indicators",
        json=data,
    )

    assert second_response.status_code == 409


# TEST 13: Indicator domain normalization

def test_domain_indicator_normalization(client):

    response = client.post(
        "/api/threat-intelligence/indicators",
        json={
            "indicator_type": "domain",
            "value": "TEST.EXAMPLE.COM.",
            "reputation": "unknown",
            "confidence": 50,
        },
    )

    assert response.status_code == 201

    assert response.json()["value"] == "test.example.com"


# TEST 14: Invalid SHA256 indicator

def test_invalid_sha256_indicator(client):

    response = client.post(
        "/api/threat-intelligence/indicators",
        json={
            "indicator_type": "sha256",
            "value": "invalid-hash",
            "reputation": "unknown",
        },
    )

    assert response.status_code == 422


# TEST 15: Invalid confidence score

def test_invalid_indicator_confidence(client):

    response = client.post(
        "/api/threat-intelligence/indicators",
        json={
            "indicator_type": "ip",
            "value": "192.0.2.50",
            "confidence": 101,
        },
    )

    assert response.status_code == 422