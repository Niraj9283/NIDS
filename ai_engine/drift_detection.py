"""Concept drift detection (ADWIN-style) and multi-window host behavioural analysis."""

from __future__ import annotations

import math
import time
from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from typing import Any, Deque, Dict, List, Optional


@dataclass
class DriftSignal:
    metric_name: str
    drifted: bool
    baseline_mean: float
    recent_mean: float
    z_score: float
    sample_count: int
    message: str


class ADWINStreamMonitor:
    """Adaptive windowing change detector comparing recent sub-window vs reference window.

    Drift warnings indicate distribution shifts (NOT automatically cyberattacks).
    """

    def __init__(self, max_window: int = 400, min_subwindow: int = 30, delta: float = 0.01) -> None:
        self.max_window = max_window
        self.min_subwindow = min_subwindow
        self.delta = delta
        self._series: Dict[str, Deque[float]] = defaultdict(lambda: deque(maxlen=max_window))

    def update(self, metric_name: str, value: float) -> Optional[DriftSignal]:
        buf = self._series[metric_name]
        buf.append(float(value))
        n = len(buf)
        if n < self.min_subwindow * 2:
            return None

        vals = list(buf)
        split = n // 2
        w0 = vals[:split]
        w1 = vals[split:]
        m0 = sum(w0) / len(w0)
        m1 = sum(w1) / len(w1)
        v0 = sum((x - m0) ** 2 for x in w0) / max(1, len(w0) - 1)
        v1 = sum((x - m1) ** 2 for x in w1) / max(1, len(w1) - 1)
        se = math.sqrt(max(1e-9, v0 / len(w0) + v1 / len(w1)))
        z = abs(m1 - m0) / se

        # Hoeffding/normal threshold adjusted by delta
        crit = math.sqrt(2.0 * math.log(2.0 / self.delta))
        drifted = z >= crit and abs(m1 - m0) > 0.05
        if drifted:
            # Trim older window after detecting change
            self._series[metric_name] = deque(w1, maxlen=self.max_window)
            return DriftSignal(
                metric_name=metric_name,
                drifted=True,
                baseline_mean=round(m0, 4),
                recent_mean=round(m1, 4),
                z_score=round(z, 3),
                sample_count=n,
                message=(
                    f"Distribution drift detected on '{metric_name}': "
                    f"baseline mean {m0:.3f} shifted to {m1:.3f} (z={z:.2f})."
                ),
            )
        return None


@dataclass
class _HostFlowEvent:
    timestamp: float
    dst_ip: str
    dst_port: int
    protocol: str
    packet_rate: float
    byte_rate: float
    duration_us: float
    failed_conn: bool
    suspicious: bool


class BehaviouralWindowAnalyzer:
    """Analyses per-host and global network behaviour across 10s, 30s, 1m, and 5m windows."""

    WINDOWS_SEC: Dict[str, int] = {
        "10s": 10,
        "30s": 30,
        "1m": 60,
        "5m": 300,
    }

    def __init__(self, max_events: int = 10_000) -> None:
        self._events: Deque[tuple[str, _HostFlowEvent]] = deque(maxlen=max_events)
        self._host_baselines: Dict[str, Dict[str, float]] = {}

    def record_flow(
        self,
        source_ip: str,
        destination_ip: str,
        destination_port: int,
        protocol: str,
        features: Dict[str, float],
        suspicious: bool,
        timestamp: Optional[float] = None,
    ) -> Dict[str, Any]:
        ts = timestamp or time.time()
        syn = float(features.get("SYN Flag Count", 0.0) or 0.0)
        rst = float(features.get("RST Flag Count", 0.0) or 0.0)
        ack = float(features.get("ACK Flag Count", 0.0) or 0.0)
        failed = (syn >= 1.0 and rst >= 1.0 and ack <= 1.0)

        ev = _HostFlowEvent(
            timestamp=ts,
            dst_ip=destination_ip,
            dst_port=destination_port,
            protocol=protocol,
            packet_rate=float(features.get("Flow Packets/s", 0.0) or 0.0),
            byte_rate=float(features.get("Flow Bytes/s", 0.0) or 0.0),
            duration_us=float(features.get("Flow Duration", 0.0) or 0.0),
            failed_conn=failed,
            suspicious=suspicious,
        )
        self._events.append((source_ip, ev))

        # Update exponential moving baseline for host
        base = self._host_baselines.setdefault(
            source_ip,
            {"avg_pkt_rate": ev.packet_rate, "avg_byte_rate": ev.byte_rate, "count": 0.0},
        )
        n = base["count"] + 1.0
        alpha = min(0.2, 1.0 / n)
        base["avg_pkt_rate"] = (1.0 - alpha) * base["avg_pkt_rate"] + alpha * ev.packet_rate
        base["avg_byte_rate"] = (1.0 - alpha) * base["avg_byte_rate"] + alpha * ev.byte_rate
        base["count"] = n

        return self.host_summary(source_ip, window_key="1m", now=ts)

    def window_overview(self, window_key: str = "1m", now: Optional[float] = None) -> Dict[str, Any]:
        sec = self.WINDOWS_SEC.get(window_key, 60)
        ref = now or time.time()
        cutoff = ref - sec
        recent = [(ip, ev) for ip, ev in self._events if ev.timestamp >= cutoff]
        protos = Counter(ev.protocol for _, ev in recent)
        unique_sources = len({ip for ip, _ in recent})
        unique_dsts = len({ev.dst_ip for _, ev in recent})
        unique_ports = len({ev.dst_port for _, ev in recent})
        failed_cnt = sum(1 for _, ev in recent if ev.failed_conn)
        susp_cnt = sum(1 for _, ev in recent if ev.suspicious)

        return {
            "window": window_key,
            "total_flows": len(recent),
            "unique_source_ips": unique_sources,
            "unique_destination_ips": unique_dsts,
            "unique_destination_ports": unique_ports,
            "failed_connection_patterns": failed_cnt,
            "suspicious_flows": susp_cnt,
            "protocol_distribution": dict(protos),
            "avg_packet_rate": round(sum(ev.packet_rate for _, ev in recent) / max(1, len(recent)), 2),
        }

    def host_summary(self, source_ip: str, window_key: str = "1m", now: Optional[float] = None) -> Dict[str, Any]:
        sec = self.WINDOWS_SEC.get(window_key, 60)
        ref = now or time.time()
        cutoff = ref - sec
        host_events = [ev for ip, ev in self._events if ip == source_ip and ev.timestamp >= cutoff]
        base = self._host_baselines.get(source_ip, {"avg_pkt_rate": 0.0, "avg_byte_rate": 0.0, "count": 0.0})

        curr_pkt_rate = sum(ev.packet_rate for ev in host_events) / max(1, len(host_events))
        spike_ratio = curr_pkt_rate / max(1.0, base["avg_pkt_rate"]) if base["count"] >= 5 else 1.0
        unique_ports = len({ev.dst_port for ev in host_events})
        unique_dsts = len({ev.dst_ip for ev in host_events})
        failed_cnt = sum(1 for ev in host_events if ev.failed_conn)
        susp_cnt = sum(1 for ev in host_events if ev.suspicious)

        deviations: List[str] = []
        if unique_ports >= 10:
            deviations.append(f"High unique destination port fan-out ({unique_ports} ports in {window_key})")
        if failed_cnt >= 5:
            deviations.append(f"Repeated failed/SYN-RST connection attempts ({failed_cnt} in {window_key})")
        if spike_ratio >= 4.0 and curr_pkt_rate > 500:
            deviations.append(f"Packet rate spike ({spike_ratio:.1f}x host baseline)")

        return {
            "source_ip": source_ip,
            "window": window_key,
            "connection_frequency": len(host_events),
            "unique_destination_ips": unique_dsts,
            "unique_destination_ports": unique_ports,
            "failed_connection_patterns": failed_cnt,
            "suspicious_events": susp_cnt,
            "baseline_pkt_rate": round(base["avg_pkt_rate"], 2),
            "current_pkt_rate": round(curr_pkt_rate, 2),
            "deviation_flags": deviations,
        }

    def all_host_profiles(self, window_key: str = "5m") -> List[Dict[str, Any]]:
        now = time.time()
        ips = sorted({ip for ip, _ in self._events})
        return [self.host_summary(ip, window_key=window_key, now=now) for ip in ips]
