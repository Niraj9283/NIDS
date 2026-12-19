"""Performance benchmark tests measuring packet throughput, loss, memory, CPU, and latency."""

from __future__ import annotations

import queue
import time

import psutil

from network_monitor.capture_health import CaptureHealthMonitor
from network_monitor.packet_capture import PacketRecord
from network_monitor.traffic_analyser import TrafficAnalyser


def _run_rate_benchmark(packet_count: int, queue_capacity: int = 10_000) -> dict[str, float]:
    proc = psutil.Process()
    rss_before = proc.memory_info().rss / (1024.0 * 1024.0)
    cpu_before = proc.cpu_times()

    pkt_queue: queue.Queue[PacketRecord] = queue.Queue(maxsize=queue_capacity)
    analyser = TrafficAnalyser(flow_timeout_sec=120.0)
    health_mon = CaptureHealthMonitor(max_queue_size=queue_capacity, started_at=time.time())

    dropped = 0
    t_start = time.perf_counter()

    # Producer: enqueue packets
    base_ts = 1_700_000_000.0
    for i in range(packet_count):
        is_fin = (i % 10 == 9)
        rec = PacketRecord(
            timestamp=base_ts + i * 0.0001,
            src_ip=f"10.0.{(i // 250) % 250}.{(i % 250) + 1}",
            dst_ip="192.168.1.100",
            src_port=40000 + (i % 500),
            dst_port=443,
            protocol="TCP",
            packet_size=128,
            header_len=40,
            payload_len=88,
            tcp_flags={"FIN": int(is_fin), "SYN": int(i % 10 == 0), "RST": 0, "PSH": 0, "ACK": 1, "URG": 0, "CWE": 0, "ECE": 0},
            tcp_window=64240,
            tcp_seq=1000 + i,
        )
        try:
            pkt_queue.put_nowait(rec)
        except queue.Full:
            dropped += 1

    peak_q = pkt_queue.qsize()
    # Consumer: drain queue into TrafficAnalyser + FlowExtractor
    completed_flows = []
    while not pkt_queue.empty():
        pkt = pkt_queue.get_nowait()
        analyser.process_packet(pkt, lambda f: completed_flows.append(f))
    for fl in analyser.flow_extractor.flush_all():
        analyser.flows_completed += 1
        completed_flows.append(fl)

    elapsed = max(1e-6, time.perf_counter() - t_start)
    rss_after = proc.memory_info().rss / (1024.0 * 1024.0)
    cpu_after = proc.cpu_times()
    cpu_sec = (cpu_after.user - cpu_before.user) + (cpu_after.system - cpu_before.system)

    health = health_mon.evaluate(
        status="RUNNING",
        mode="LIVE",
        queue_depth=peak_q,
        packets_captured=analyser.total_packets,
        bytes_captured=analyser.total_bytes,
        packets_dropped_overflow=dropped,
        active_flows=analyser.flow_extractor.active_flow_count,
        max_active_flows=analyser.flow_extractor.max_active_flows,
    )

    return {
        "packets": float(packet_count),
        "throughput_pps": round(analyser.total_packets / elapsed, 2),
        "packet_loss": float(dropped),
        "flows_generated": float(len(completed_flows)),
        "flow_rate_fps": round(len(completed_flows) / elapsed, 2),
        "rss_delta_mb": round(rss_after - rss_before, 3),
        "cpu_time_sec": round(cpu_sec, 4),
        "peak_queue_util_pct": float(health["queue_utilization_pct"]),
        "e2e_latency_ms": round(elapsed * 1000.0, 2),
    }


def test_increasing_packet_rate_benchmarks():
    results = [_run_rate_benchmark(n) for n in (500, 2000, 5000)]
    for res in results:
        assert res["packets"] > 0
        assert res["throughput_pps"] > 0
        assert res["flows_generated"] > 0
        assert res["flow_rate_fps"] > 0
        assert res["e2e_latency_ms"] > 0
        assert res["packet_loss"] == 0.0
        assert res["peak_queue_util_pct"] <= 100.0
