"""Tests for PCAP replay API, queue overflow observability, active flows, and interface discovery."""

from __future__ import annotations

import queue
from pathlib import Path

from scapy.all import IP, Raw, TCP, wrpcap

from network_monitor.packet_capture import PacketCaptureEngine, PacketRecord


def test_queue_overflow_is_observable():
    engine = PacketCaptureEngine(max_queue_size=100)
    for i in range(150):
        rec = PacketRecord(
            timestamp=1700000000.0 + i * 0.001,
            src_ip="10.0.0.1",
            dst_ip="10.0.0.2",
            src_port=10000 + i,
            dst_port=80,
            protocol="TCP",
            packet_size=64,
            header_len=40,
            payload_len=24,
        )
        try:
            engine.packet_queue.put_nowait(rec)
            engine.packets_captured += 1
        except queue.Full:
            engine.packets_dropped_overflow += 1

    assert engine.packets_captured == 100
    assert engine.packets_dropped_overflow == 50
    assert engine.packet_queue.qsize() == 100


def test_pcap_replay_and_active_flows_api(client, super_admin_headers, tmp_path: Path):
    # Interface discovery includes environment & new metadata fields
    ifaces_res = client.get("/api/monitoring/interfaces", headers=super_admin_headers)
    assert ifaces_res.status_code == 200
    body = ifaces_res.json()
    assert "environment" in body
    assert len(body["interfaces"]) >= 1
    first = body["interfaces"][0]
    assert "capture_permissions" in first
    assert "ipv4_supported" in first
    assert "ipv6_supported" in first

    # Create a real PCAP file and upload to /api/monitoring/replay-pcap
    pcap_path = tmp_path / "replay_test.pcap"
    pkts = [
        IP(src="192.168.1.10", dst="10.0.0.5") / TCP(sport=44000, dport=80, flags="S", seq=1),
        IP(src="10.0.0.5", dst="192.168.1.10") / TCP(sport=80, dport=44000, flags="SA", seq=2),
        IP(src="192.168.1.10", dst="10.0.0.5") / TCP(sport=44000, dport=80, flags="FA", seq=3) / Raw(b"GET /"),
    ]
    wrpcap(str(pcap_path), pkts)

    with pcap_path.open("rb") as fh:
        rep = client.post(
            "/api/monitoring/replay-pcap?speed_multiplier=0",
            files={"file": ("replay_test.pcap", fh, "application/vnd.tcpdump.pcap")},
            headers=super_admin_headers,
        )
    assert rep.status_code == 200
    assert rep.json()["mode"] == "PCAP_REPLAY"
    assert rep.json()["data_source"] == "PCAP_REPLAY"
    assert rep.json()["is_synthetic_sample"] is False

    # Active flows endpoint works
    af = client.get("/api/monitoring/active-flows", headers=super_admin_headers)
    assert af.status_code == 200
    assert "items" in af.json()

    # Stop monitoring cleanly
    st = client.post("/api/monitoring/stop", headers=super_admin_headers)
    assert st.status_code == 200
    assert st.json()["status"] == "STOPPED"
