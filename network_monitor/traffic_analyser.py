"""Traffic counter and flow-to-detection bridge."""

from __future__ import annotations

from collections import Counter
from typing import Any, Callable, Dict, List

from network_monitor.flow_extractor import FlowExtractor
from network_monitor.packet_capture import PacketRecord


class TrafficAnalyser:
    """Maintains live packet/byte/protocol counters and feeds completed flows to detection."""

    def __init__(self, flow_timeout_sec: float = 30.0) -> None:
        self.flow_extractor = FlowExtractor(flow_timeout_sec=flow_timeout_sec)
        self.total_packets: int = 0
        self.total_bytes: int = 0
        self.incoming_bytes: int = 0
        self.outgoing_bytes: int = 0
        self.flows_completed: int = 0
        self.protocol_counts: Counter[str] = Counter()

    def process_packet(
        self,
        pkt: PacketRecord,
        on_flow: Callable[[Dict[str, Any]], None],
    ) -> List[Dict[str, Any]]:
        self.total_packets += 1
        self.total_bytes += pkt.packet_size
        self.protocol_counts[pkt.protocol] += 1
        # Heuristic inbound vs outbound accounting
        if pkt.dst_port in {80, 443, 22, 53, 8000, 8080}:
            self.incoming_bytes += pkt.packet_size
        else:
            self.outgoing_bytes += pkt.packet_size

        completed = self.flow_extractor.ingest_packet(pkt)
        for flow in completed:
            self.flows_completed += 1
            on_flow(flow)
        return completed

    def snapshot(self) -> Dict[str, Any]:
        return {
            "total_packets": self.total_packets,
            "total_bytes": self.total_bytes,
            "incoming_bytes": self.incoming_bytes,
            "outgoing_bytes": self.outgoing_bytes,
            "active_flows": self.flow_extractor.active_flow_count,
            "flows_completed": self.flows_completed,
            "protocol_distribution": dict(self.protocol_counts),
        }
