"""Tests for network interface discovery, Scapy packet parsing, flow extraction, and traffic analyser."""

from __future__ import annotations

import numpy as np
from scapy.layers.inet import IP, TCP, UDP
from scapy.packet import Raw

from ai_engine.feature_extraction.network_features import CIC_FLOW_FEATURES
from network_monitor.flow_extractor import FlowExtractor
from network_monitor.packet_capture import PacketCaptureEngine, discover_interfaces, parse_scapy_packet
from network_monitor.traffic_analyser import TrafficAnalyser


def test_discover_interfaces_returns_list():
    ifaces = discover_interfaces()
    assert isinstance(ifaces, list)
    assert len(ifaces) > 0
    assert "name" in ifaces[0]


def test_scapy_packet_parsing_and_malformed_handling():
    tcp_pkt = IP(src="10.0.0.5", dst="10.0.0.1") / TCP(sport=54321, dport=80, flags="S", window=8192) / Raw(b"GET /")
    tcp_pkt.time = 1000.0
    parsed = parse_scapy_packet(tcp_pkt)
    assert parsed is not None
    assert parsed.protocol == "TCP"
    assert parsed.src_ip == "10.0.0.5"
    assert parsed.dst_port == 80
    assert parsed.tcp_flags["SYN"] == 1
    assert parsed.tcp_window == 8192

    udp_pkt = IP(src="10.0.0.5", dst="8.8.8.8") / UDP(sport=12345, dport=53) / Raw(b"dns")
    udp_pkt.time = 1001.0
    parsed_udp = parse_scapy_packet(udp_pkt)
    assert parsed_udp is not None
    assert parsed_udp.protocol == "UDP"

    # Non-IP / malformed packet returns None safely
    assert parse_scapy_packet(Raw(b"garbage")) is None


def test_flow_extractor_produces_exact_77_features():
    extractor = FlowExtractor(flow_timeout_sec=60.0)
    p1 = parse_scapy_packet(IP(src="192.168.1.10", dst="192.168.1.1") / TCP(sport=50000, dport=443, flags="S"))
    p2 = parse_scapy_packet(IP(src="192.168.1.1", dst="192.168.1.10") / TCP(sport=443, dport=50000, flags="SA"))
    p3 = parse_scapy_packet(IP(src="192.168.1.10", dst="192.168.1.1") / TCP(sport=50000, dport=443, flags="FA"))
    assert p1 and p2 and p3
    p1.timestamp, p2.timestamp, p3.timestamp = 100.0, 100.01, 100.05

    assert extractor.ingest_packet(p1) == []
    assert extractor.ingest_packet(p2) == []
    completed = extractor.ingest_packet(p3)
    assert len(completed) == 1

    flow = completed[0]
    assert flow["source_ip"] == "192.168.1.10"
    assert flow["destination_port"] == 443
    feats = flow["features"]
    assert list(feats.keys()) == CIC_FLOW_FEATURES
    assert all(np.isfinite(float(v)) for v in feats.values())
    assert feats["Total Fwd Packets"] == 2.0
    assert feats["Total Backward Packets"] == 1.0
    assert feats["FIN Flag Count"] == 1.0


def test_traffic_analyser_and_invalid_interface_error():
    analyser = TrafficAnalyser()
    p1 = parse_scapy_packet(IP(src="10.0.0.2", dst="10.0.0.1") / TCP(sport=1111, dport=80, flags="F"))
    assert p1 is not None
    emitted = []
    analyser.process_packet(p1, emitted.append)
    snap = analyser.snapshot()
    assert snap["total_packets"] == 1
    assert snap["flows_completed"] == 1
    assert len(emitted) == 1

    engine = PacketCaptureEngine()
    try:
        engine.start("NON_EXISTENT_INTERFACE_XYZ_999")
        assert False, "Expected ValueError for invalid interface"
    except ValueError:
        pass
