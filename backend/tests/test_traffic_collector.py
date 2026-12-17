from types import SimpleNamespace

from app.collectors.traffic_collector import (
    TrafficCollector,
)


def test_collect_traffic(monkeypatch):

    fake_counters = {
        "Lab Ethernet": SimpleNamespace(
            bytes_sent=1000,
            bytes_recv=5000,
            packets_sent=10,
            packets_recv=50,
            errin=0,
            errout=0,
            dropin=0,
            dropout=0,
        )
    }

    fake_stats = {
        "Lab Ethernet": SimpleNamespace(
            isup=True,
            speed=1000,
            mtu=1500,
        )
    }

    monkeypatch.setattr(
        "psutil.net_io_counters",
        lambda **kwargs: fake_counters,
    )

    monkeypatch.setattr(
        "psutil.net_if_stats",
        lambda: fake_stats,
    )

    collector = TrafficCollector()

    result = collector.collect()

    assert result["source"] == "local_os_counters"
    assert result["total_interfaces"] == 1
    assert result["active_interfaces"] == 1

    interface = result["interfaces"][0]

    assert interface["interface_name"] == "Lab Ethernet"
    assert interface["status"] == "up"
    assert interface["bytes_sent"] == 1000
    assert interface["bytes_received"] == 5000
    assert interface["packets_sent"] == 10
    assert interface["packets_received"] == 50
    assert interface["link_speed_mbps"] == 1000
    assert interface["mtu"] == 1500


def test_empty_network_interfaces(monkeypatch):

    monkeypatch.setattr(
        "psutil.net_io_counters",
        lambda **kwargs: {},
    )

    monkeypatch.setattr(
        "psutil.net_if_stats",
        lambda: {},
    )

    collector = TrafficCollector()

    result = collector.collect()

    assert result["total_interfaces"] == 0
    assert result["active_interfaces"] == 0
    assert result["interfaces"] == []


def test_unknown_interface_status(monkeypatch):

    fake_counters = {
        "Unknown Interface": SimpleNamespace(
            bytes_sent=0,
            bytes_recv=0,
            packets_sent=0,
            packets_recv=0,
            errin=0,
            errout=0,
            dropin=0,
            dropout=0,
        )
    }

    monkeypatch.setattr(
        "psutil.net_io_counters",
        lambda **kwargs: fake_counters,
    )

    monkeypatch.setattr(
        "psutil.net_if_stats",
        lambda: {},
    )

    collector = TrafficCollector()

    result = collector.collect()

    interface = result["interfaces"][0]

    assert interface["status"] == "unknown"
    assert interface["link_speed_mbps"] is None
    assert interface["mtu"] is None