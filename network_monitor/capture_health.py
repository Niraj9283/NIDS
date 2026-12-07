"""Capture worker health, queue utilization, packet-loss, and throughput diagnostics."""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Dict, Optional


@dataclass
class CaptureHealthMonitor:
    """Tracks packet capture stability, queue pressure, and packet loss indicators."""

    max_queue_size: int = 10_000
    started_at: Optional[float] = None

    def evaluate(
        self,
        status: str,
        mode: str,
        queue_depth: int,
        packets_captured: int,
        packets_dropped_overflow: int,
        malformed_packets: int,
        active_flows: int,
        max_active_flows: int,
        last_error: Optional[str] = None,
    ) -> Dict[str, Any]:
        queue_util = round((queue_depth / max(1, self.max_queue_size)) * 100.0, 2)
        total_seen = packets_captured + packets_dropped_overflow + malformed_packets
        drop_rate = round((packets_dropped_overflow / max(1, total_seen)) * 100.0, 3)

        if last_error or status == "ERROR":
            health = "ERROR"
        elif status == "PAUSED":
            health = "PAUSED"
        elif status == "STOPPED":
            health = "IDLE"
        elif queue_util >= 80.0 or drop_rate >= 1.0 or active_flows >= int(max_active_flows * 0.9):
            health = "DEGRADED"
        else:
            health = "HEALTHY"

        uptime = (time.time() - self.started_at) if (self.started_at and status in {"RUNNING", "PAUSED"}) else 0.0
        pkt_rate = round(packets_captured / max(1.0, uptime), 2) if uptime > 0 else 0.0

        return {
            "health": health,
            "worker_status": status,
            "mode": mode,
            "queue_depth": queue_depth,
            "max_queue_size": self.max_queue_size,
            "queue_utilization_pct": queue_util,
            "packets_captured": packets_captured,
            "packets_dropped_overflow": packets_dropped_overflow,
            "malformed_packets": malformed_packets,
            "packet_loss_pct": drop_rate,
            "packets_per_second": pkt_rate,
            "active_flows": active_flows,
            "max_active_flows": max_active_flows,
            "last_error": last_error,
        }
