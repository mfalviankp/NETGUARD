"""Discovery restricted to the isolated NETGUARD IPv4 lab."""
import ipaddress
import os
import socket
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from sqlalchemy import select
from app.collectors.network_interfaces import get_interfaces, resolve_mac
from app.models.asset import Asset

LAB_CIDR = "192.168.50.0/24"
LAB_NETWORK = ipaddress.ip_network(LAB_CIDR)
OUI = {"00:0C:29": "VMware", "00:50:56": "VMware", "00:05:69": "VMware", "08:00:27": "Oracle VirtualBox", "00:15:5D": "Microsoft Hyper-V"}


def vendor_for(mac):
    if not mac:
        return None
    normalized = mac.upper().replace("-", ":")
    if int(normalized[:2], 16) & 2:
        return None
    return OUI.get(normalized[:8])


def classify(hostname, *, local=False):
    if local:
        return "workstation"
    name = (hostname or "").lower()
    for keywords, kind in [(('router', 'gateway'), 'router'), (('printer', 'print'), 'printer'), (('server', 'srv'), 'server'), (('android', 'iphone'), 'mobile'), (('desktop', 'laptop', 'workstation'), 'workstation')]:
        if any(word in name for word in keywords):
            return kind
    return "unknown"


def lab_readiness(interfaces):
    candidate = None
    for item in interfaces:
        label = (item["name"] + " " + item["description"]).lower()
        host_only = any(marker in label for marker in ("host-only", "host only", "vmnet1")) and "vmnet8" not in label
        if not item["is_up"] or item["interface_type"] != "ethernet" or item["gateways"] or not host_only:
            continue
        for address in item["addresses"]:
            if address["family"] == "IPv4" and address["network"] == LAB_CIDR:
                candidate = {"interface_index": item["index"], "interface_name": item["name"], "source_ip": address["ip_address"], "mac_address": item["mac_address"], "dns_servers": [ip for ip in item["dns_servers"] if ipaddress.ip_address(ip) in LAB_NETWORK]}
                break
    enabled = candidate is not None and os.getenv("NETGUARD_ISOLATED_LAB") == "1"
    reason = "Isolated host-only lab adapter verified" if enabled else ("Confirm isolated lab configuration with NETGUARD_ISOLATED_LAB=1 before active discovery" if candidate else "No active host-only Ethernet adapter for 192.168.50.0/24 without a gateway; use synthetic mode")
    return {"cidr": LAB_CIDR, "active_ready": enabled, "reason": reason, "interface": candidate, "response_mode": "dry_run"}


def synthetic_hosts():
    return [
        {"ip_address": "192.168.50.101", "mac_address": "00:0C:29:50:00:01", "hostname": "lab-router-synthetic"},
        {"ip_address": "192.168.50.102", "mac_address": "08:00:27:50:00:02", "hostname": "lab-server-synthetic"},
        {"ip_address": "192.168.50.103", "mac_address": "00:15:5D:50:00:03", "hostname": "lab-workstation-synthetic"},
    ]


def discover_hosts(interface):
    from app.collectors.lab_dns import lab_hostname
    def probe(address):
        ip = str(address)
        local = ip == interface["source_ip"]
        mac = interface["mac_address"] if local else resolve_mac(ip, interface["source_ip"])
        if not local and not mac:
            return None
        return {"ip_address": ip, "mac_address": mac, "hostname": socket.gethostname() if local else lab_hostname(ip, interface), "local": local}
    with ThreadPoolExecutor(max_workers=16) as pool:
        return [host for host in pool.map(probe, LAB_NETWORK.hosts()) if host is not None]


def sync_assets(db, hosts, source, *, now=None):
    now = now or datetime.now(timezone.utc)
    seen = set()
    counts = {"created": 0, "updated": 0, "offline": 0, "skipped": 0}
    for host in hosts:
        ip = str(ipaddress.ip_address(host["ip_address"]))
        if ipaddress.ip_address(ip) not in LAB_NETWORK:
            raise ValueError("Discovery result is outside the authorized lab")
        seen.add(ip)
        asset = db.scalar(select(Asset).where(Asset.ip_address == ip))
        if source == "synthetic" and asset is not None and asset.source != "synthetic":
            counts["skipped"] += 1
            continue
        if asset is None:
            asset = Asset(ip_address=ip, source=source, first_seen=now, device_type="unknown", status="unknown")
            db.add(asset)
            counts["created"] += 1
        else:
            counts["updated"] += 1
        if source == "lab_discovery" and asset.source == "synthetic":
            asset.source = source
            asset.hostname = None
            asset.device_type = "unknown"
        asset.mac_address = host.get("mac_address") or asset.mac_address
        asset.hostname = asset.hostname or host.get("hostname")
        asset.vendor = asset.vendor or vendor_for(asset.mac_address)
        if asset.device_type == "unknown":
            asset.device_type = classify(asset.hostname, local=host.get("local", False))
        asset.status = "online"
        asset.last_seen = now
    for asset in db.scalars(select(Asset).where(Asset.source == source)).all():
        if ipaddress.ip_address(asset.ip_address) in LAB_NETWORK and asset.ip_address not in seen and asset.status != "offline":
            asset.status = "offline"
            counts["offline"] += 1
    db.commit()
    return {**counts, "discovered": len(seen), "mode": source, "cidr": LAB_CIDR, "completed_at": now.isoformat(), "response_mode": "dry_run"}
