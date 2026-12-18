import pytest

from scapy.all import IP, TCP, UDP, ICMP, wrpcap

from app.collectors.flow_collector import (
    collect_pcap,
)


def make_tcp(
    timestamp=1000,
    src="192.168.50.20",
    dst="192.168.50.10",
    sport=50000,
    dport=443,
):

    packet = IP(
        src=src,
        dst=dst,
    ) / TCP(
        sport=sport,
        dport=dport,
    )

    packet.time = timestamp

    return packet


def create_pcap(tmp_path, packets):

    path = tmp_path / "test_lab.pcap"

    wrpcap(str(path), packets)

    return path


def test_tcp_flow_aggregation(tmp_path):

    path = create_pcap(
        tmp_path,
        [
            make_tcp(1000),
            make_tcp(1002),
        ],
    )

    result = collect_pcap(
        path,
        synthetic=True,
    )

    assert result["source"] == "synthetic_pcap"
    assert result["total_flows"] == 1
    assert result["accepted_packets"] == 2
    assert result["total_bytes"] == 80

    flow = result["flows"][0]

    assert flow["packets_count"] == 2
    assert flow["duration_seconds"] == 2
    assert flow["throughput_mbps"] == pytest.approx(
        0.00032
    )


def test_reverse_direction_separate_flow(tmp_path):

    path = create_pcap(
        tmp_path,
        [
            make_tcp(1000),

            make_tcp(
                timestamp=1001,
                src="192.168.50.10",
                dst="192.168.50.20",
                sport=443,
                dport=50000,
            ),
        ],
    )

    result = collect_pcap(path)

    assert result["total_flows"] == 2


def test_udp_and_icmp_support(tmp_path):

    udp = IP(
        src="192.168.50.20",
        dst="192.168.50.1",
    ) / UDP(
        sport=53000,
        dport=53,
    )

    icmp = IP(
        src="192.168.50.20",
        dst="192.168.50.10",
    ) / ICMP()

    udp.time = 1000
    icmp.time = 1001

    path = create_pcap(
        tmp_path,
        [udp, icmp],
    )

    result = collect_pcap(path)

    protocols = {
        flow["protocol"]
        for flow in result["flows"]
    }

    assert protocols == {"UDP", "ICMP"}
    assert result["total_flows"] == 2
    assert result["total_bytes"] == 56


def test_outside_lab_is_ignored(tmp_path):

    path = create_pcap(
        tmp_path,
        [
            make_tcp(1000),

            make_tcp(
                timestamp=1001,
                dst="203.0.113.10",
            ),
        ],
    )

    result = collect_pcap(path)

    assert result["total_packets"] == 2
    assert result["accepted_packets"] == 1
    assert result["ignored_packets"] == 1
    assert result["total_flows"] == 1


def test_flow_inactivity_timeout(tmp_path):

    path = create_pcap(
        tmp_path,
        [
            make_tcp(1000),
            make_tcp(1035),
        ],
    )

    result = collect_pcap(path)

    assert result["total_flows"] == 2


def test_out_of_order_timestamps(tmp_path):

    path = create_pcap(
        tmp_path,
        [
            make_tcp(1005),
            make_tcp(1000),
        ],
    )

    result = collect_pcap(path)

    assert result["total_flows"] == 1

    assert (
        result["flows"][0]["duration_seconds"]
        == 5
    )


def test_packet_limit(tmp_path, monkeypatch):

    path = create_pcap(
        tmp_path,
        [
            make_tcp(1000),
            make_tcp(1001),
        ],
    )

    monkeypatch.setattr(
        "app.collectors.flow_collector.MAX_PACKETS",
        1,
    )

    with pytest.raises(
        ValueError,
        match="packet limit",
    ):

        collect_pcap(path)


def test_missing_capture_file(tmp_path):

    path = tmp_path / "missing.pcap"

    with pytest.raises(
        ValueError,
        match="PCAP file not found",
    ):

        collect_pcap(path)
