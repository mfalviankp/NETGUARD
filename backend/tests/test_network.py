import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool
from app.main import app
from app.database.base import Base
from app.database.session import get_db
from app.models.asset import Asset
from app.collectors import network_discovery as discovery
from app.collectors.network_interfaces import get_interfaces
from app.collectors.lab_dns import decode_name, lab_hostname


def lab_adapter(**changes):
    item = {"index": 42, "name": "VMware Network Adapter VMnet1", "description": "VMware Virtual Ethernet Adapter", "is_up": True, "interface_type": "ethernet", "gateways": [], "mac_address": "00:50:56:C0:00:01", "addresses": [{"family": "IPv4", "ip_address": "192.168.50.1", "network": discovery.LAB_CIDR}], "dns_servers": []}
    item.update(changes)
    return item


class NetworkTests(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
        Base.metadata.create_all(self.engine)
        def test_db():
            with Session(self.engine) as db:
                yield db
        app.dependency_overrides[get_db] = test_db
        self.client = TestClient(app)

    def tearDown(self):
        self.client.close()
        app.dependency_overrides.clear()
        self.engine.dispose()

    def test_synthetic_http_sync_is_idempotent_and_never_scans(self):
        with patch.object(discovery, "resolve_mac", side_effect=AssertionError("Unexpected scan")):
            a = self.client.post("/api/network/discovery", json={"mode": "synthetic"})
            b = self.client.post("/api/network/discovery", json={"mode": "synthetic"})
        self.assertEqual(a.status_code, 200, a.text)
        self.assertEqual(a.json()["created"], 3)
        self.assertEqual(b.json()["created"], 0)
        self.assertEqual(b.json()["updated"], 3)
        assets = self.client.get("/api/assets").json()
        self.assertEqual(len(assets), 3)
        self.assertEqual({a["source"] for a in assets}, {"synthetic"})
        self.assertEqual({a["device_type"] for a in assets}, {"router", "server", "workstation"})
        self.assertEqual(self.client.get("/api/network/assets/summary").json()["total_assets"], 3)

    def test_reject_other_subnets_and_unknown_mode(self):
        with patch.object(discovery, "discover_hosts", side_effect=AssertionError("Unexpected scan")):
            for cidr in ("192.168.0.0/24", "8.8.8.0/24", "0.0.0.0/0", "192.168.50.0/23"):
                self.assertEqual(self.client.post("/api/network/discovery", json={"cidr": cidr, "mode": "active"}).status_code, 422)
            self.assertEqual(self.client.post("/api/network/discovery", json={"mode": "bad"}).status_code, 422)

    def test_active_rejects_wifi_nat_down_and_missing_lab(self):
        rejected = [[], [lab_adapter(interface_type="wifi")], [lab_adapter(gateways=["192.168.50.254"])], [lab_adapter(is_up=False)], [lab_adapter(name="VMnet8")]]
        with patch.dict(os.environ, {"NETGUARD_ISOLATED_LAB": "1"}), patch.object(discovery, "discover_hosts", side_effect=AssertionError("Unexpected scan")):
            for adapters in rejected:
                with patch("app.api.network.get_interfaces", return_value=adapters):
                    self.assertEqual(self.client.post("/api/network/discovery", json={"mode": "active"}).status_code, 409)

    def test_isolation_attestation_required(self):
        with patch.dict(os.environ, {"NETGUARD_ISOLATED_LAB": "0"}):
            self.assertFalse(discovery.lab_readiness([lab_adapter()])["active_ready"])
        with patch.dict(os.environ, {"NETGUARD_ISOLATED_LAB": "1"}):
            self.assertTrue(discovery.lab_readiness([lab_adapter()])["active_ready"])

    def test_active_pipeline_with_mocked_lab(self):
        with patch.dict(os.environ, {"NETGUARD_ISOLATED_LAB": "1"}), patch("app.api.network.get_interfaces", return_value=[lab_adapter()]), patch.object(discovery, "discover_hosts", return_value=discovery.synthetic_hosts()) as mocked:
            response = self.client.post("/api/network/discovery", json={"mode": "active"})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["mode"], "lab_discovery")
        mocked.assert_called_once()

    def test_status_tracking_preserves_first_seen_and_risk(self):
        start = datetime(2026, 1, 1, tzinfo=timezone.utc)
        with Session(self.engine) as db:
            discovery.sync_assets(db, discovery.synthetic_hosts(), "synthetic", now=start)
            original = db.scalar(select(Asset).where(Asset.ip_address == "192.168.50.101"))
            original.risk_score = 70
            db.commit()
            discovery.sync_assets(db, [], "synthetic", now=start + timedelta(minutes=1))
            db.refresh(original)
            self.assertEqual(original.status, "offline")
            self.assertEqual(original.first_seen.replace(tzinfo=timezone.utc), start)
            self.assertEqual(original.last_seen.replace(tzinfo=timezone.utc), start)
            discovery.sync_assets(db, discovery.synthetic_hosts(), "synthetic", now=start + timedelta(minutes=2))
            db.refresh(original)
            self.assertEqual(original.status, "online")
            self.assertEqual(original.risk_score, 70)

    def test_synthetic_preserves_manual_assets(self):
        with Session(self.engine) as db:
            db.add(Asset(ip_address="192.168.50.101", hostname="Keep me", source="manual", status="unknown", device_type="server"))
            db.commit()
        self.client.post("/api/network/discovery", json={"mode": "synthetic"})
        item = next(a for a in self.client.get("/api/assets").json() if a["ip_address"] == "192.168.50.101")
        self.assertEqual((item["hostname"], item["source"], item["status"]), ("Keep me", "manual", "unknown"))

    def test_scan_failure_does_not_mark_assets_offline(self):
        self.client.post("/api/network/discovery", json={"mode": "synthetic"})
        with patch.dict(os.environ, {"NETGUARD_ISOLATED_LAB": "1"}), patch("app.api.network.get_interfaces", return_value=[lab_adapter()]), patch.object(discovery, "discover_hosts", side_effect=OSError("adapter lost")):
            self.assertEqual(self.client.post("/api/network/discovery", json={"mode": "active"}).status_code, 503)
        self.assertEqual(self.client.get("/api/network/assets/summary").json()["status_counts"]["online"], 3)

    def test_vendor_classification_and_dns_fallback(self):
        self.assertEqual(discovery.vendor_for("00:0c:29:11:22:33"), "VMware")
        self.assertIsNone(discovery.vendor_for("02:11:22:33:44:55"))
        self.assertIsNone(discovery.vendor_for("10:11:22:33:44:55"))
        self.assertEqual(discovery.classify(None), "unknown")
        self.assertEqual(discovery.classify("lab-printer"), "printer")
        with patch("app.collectors.lab_dns.socket.socket", side_effect=AssertionError("Unexpected DNS")):
            self.assertIsNone(lab_hostname("192.168.50.10", {"source_ip": "192.168.50.1", "dns_servers": ["1.1.1.1"]}))
        self.assertEqual(decode_name(bytes([3]) + b"lab" + bytes([0]), 0), ("lab", 5))
        with self.assertRaises(ValueError):
            decode_name(bytes([0xC0, 0]), 0)

    @unittest.skipUnless(sys.platform == "win32", "Windows adapter collector")
    def test_local_interface_read_only(self):
        items = get_interfaces()
        self.assertIsInstance(items, list)
        for item in items:
            self.assertIn("addresses", item)
            self.assertIn("interface_type", item)
        readiness = discovery.lab_readiness(items)
        print("LOCAL INTERFACE CHECK:", len(items), "adapters; lab ready:", readiness["active_ready"], readiness["reason"])

    def test_asset_search_filters_and_pagination(self):
        self.client.post("/api/network/discovery", json={"mode": "synthetic"})
        response = self.client.get("/api/assets?q=server&source=synthetic&status=online")
        self.assertEqual(len(response.json()), 1)
        self.assertEqual(response.json()[0]["ip_address"], "192.168.50.102")
        self.assertEqual(self.client.get("/api/assets?q=%25").json(), [])
        self.assertEqual(len(self.client.get("/api/assets?offset=1&limit=1").json()), 1)

    def test_configuration_http_and_dry_run(self):
        with patch("app.api.network.get_interfaces", return_value=[lab_adapter()]):
            data = self.client.get("/api/network/configuration").json()
        self.assertEqual(data["response_mode"], "dry_run")
        self.assertEqual(data["lab"]["cidr"], discovery.LAB_CIDR)
        self.assertEqual(self.client.get("/api/system/info").json()["response_mode"], "dry_run")

    def test_arp_pipeline_targets_only_lab_hosts(self):
        interface = discovery.lab_readiness([lab_adapter()])["interface"]
        def fake_mac(ip, source):
            self.assertTrue(ip.startswith("192.168.50."))
            self.assertEqual(source, "192.168.50.1")
            self.assertNotIn(ip, ("192.168.50.0", "192.168.50.255"))
            return "00:0C:29:11:22:33" if ip == "192.168.50.2" else None
        with patch.object(discovery, "resolve_mac", side_effect=fake_mac) as probe, patch("app.collectors.lab_dns.lab_hostname", return_value="lab-server"):
            hosts = discovery.discover_hosts(interface)
        self.assertEqual({item["ip_address"] for item in hosts}, {"192.168.50.1", "192.168.50.2"})
        self.assertEqual(probe.call_count, 253)

    def test_partial_sync_error_rolls_back(self):
        invalid = discovery.synthetic_hosts() + [{"ip_address": "8.8.8.8"}]
        with patch.object(discovery, "synthetic_hosts", return_value=invalid):
            self.assertEqual(self.client.post("/api/network/discovery", json={"mode": "synthetic"}).status_code, 503)
        self.assertEqual(self.client.get("/api/network/assets/summary").json()["total_assets"], 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
