"""Dedicated tests for bidirectional flow extraction, timeouts, memory limits, and capture health."""

from __future__ import annotations

import numpy as np
from scapy.layers.inet import IP, TCP
from scapy.packet import Raw

from ai_engine.feature_extraction.network_features import CIC_FLOW_FEATURES
from network_monitor.capture_health import CaptureHealthMonitor
from network_monitor.flow_extractor import FlowExtractor
from network_monitor.packet_capture import parse_scapy_packet


def test_bidirectional_flow_table_eviction_and_timeout():
    extractor = FlowExtractor(flow_timeout_sec=10.0, idle_split_sec=2.0, max_active_flows=3)

    # Create 4 distinct open flows -> 4th must evict oldest
    completed_all = []
    for i in range(4):
        pkt = parse_scapy_packet(IP(src="10.0.0.10", dst=f"10.0.1.{i+1}") / TCP(sport=40000 + i, dport=80, flags="S") / Raw(b"hello"))
        assert pkt is not None
        pkt.timestamp = 100.0 + i
        completed_all.extend(extractor.ingest_packet(pkt))

    assert extractor.active_flow_count == 3
    assert extractor.evicted_flows_count == 1
    assert len(completed_all) == 1
    assert list(completed_all[0]["features"].keys()) == CIC_FLOW_FEATURES

    # Flush expired at ts=115 (> 10s timeout)
    expired = extractor.flush_expired(current_ts=115.0)
    assert len(expired) == 3
    assert extractor.active_flow_count == 0
    for flow in expired:
        assert all(np.isfinite(float(v)) for v in flow["features"].values())


def test_capture_health_monitor_states():
    hm = CaptureHealthMonitor(max_queue_size=100, started_at=None)
    idle = hm.evaluate("STOPPED", "NONE", 0, 0, 0, 0, 0, 50_000)
    assert idle["health"] == "IDLE"

    healthy = hm.evaluate("RUNNING", "LIVE", 10, 500, 0, 1, 20, 50_000)
    assert healthy["health"] == "HEALTHY"
    assert healthy["queue_utilization_pct"] == 10.0

    degraded = hm.evaluate("RUNNING", "LIVE", 90, 500, 20, 0, 20, 50_000)
    assert degraded["health"] == "DEGRADED"

    err = hm.evaluate("ERROR", "LIVE", 0, 0, 0, 0, 0, 50_000, last_error="Permission denied")
    assert err["health"] == "ERROR"
