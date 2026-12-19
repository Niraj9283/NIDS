"""Bidirectional network flow aggregator producing CICFlowMeter-compatible features."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

import numpy as np

from ai_engine.feature_extraction.network_features import CIC_FLOW_FEATURES
from network_monitor.packet_capture import PacketRecord


@dataclass
class _FlowState:
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    start_ts: float
    last_ts: float
    fwd_sizes: List[int] = field(default_factory=list)
    bwd_sizes: List[int] = field(default_factory=list)
    fwd_timestamps: List[float] = field(default_factory=list)
    bwd_timestamps: List[float] = field(default_factory=list)
    all_timestamps: List[float] = field(default_factory=list)
    all_sizes: List[int] = field(default_factory=list)
    fwd_header_bytes: int = 0
    bwd_header_bytes: int = 0
    fwd_psh_flags: int = 0
    bwd_psh_flags: int = 0
    fwd_urg_flags: int = 0
    bwd_urg_flags: int = 0
    flag_counts: Dict[str, int] = field(
        default_factory=lambda: {"FIN": 0, "SYN": 0, "RST": 0, "PSH": 0, "ACK": 0, "URG": 0, "CWE": 0, "ECE": 0}
    )
    init_win_fwd: int = -1
    init_win_bwd: int = -1
    act_data_pkt_fwd: int = 0
    min_seg_size_fwd: int = 0
    fwd_max_seq: int = -1
    bwd_max_seq: int = -1
    fwd_seen_seqs: set = field(default_factory=set)
    bwd_seen_seqs: set = field(default_factory=set)
    retransmission_count: int = 0
    out_of_order_count: int = 0
    fragment_count: int = 0
    active_durations: List[float] = field(default_factory=list)
    idle_durations: List[float] = field(default_factory=list)
    _active_start: float = 0.0
    _active_last: float = 0.0

    def __post_init__(self) -> None:
        self._active_start = self.start_ts
        self._active_last = self.start_ts


def _safe_stats(values: List[float]) -> Tuple[float, float, float, float]:
    """Return (max, min, mean, std) safely for possibly empty lists."""
    if not values:
        return 0.0, 0.0, 0.0, 0.0
    arr = np.asarray(values, dtype=np.float64)
    return float(np.max(arr)), float(np.min(arr)), float(np.mean(arr)), float(np.std(arr, ddof=1) if len(arr) > 1 else 0.0)


def _iats_us(timestamps: List[float]) -> List[float]:
    if len(timestamps) < 2:
        return []
    ordered = np.sort(np.asarray(timestamps, dtype=np.float64))
    arr = np.diff(ordered) * 1_000_000.0
    return np.maximum(arr, 0.0).tolist()


class FlowExtractor:
    """Aggregates PacketRecord instances into bidirectional flows matching CIC_FLOW_FEATURES."""

    def __init__(
        self,
        flow_timeout_sec: float = 120.0,
        idle_split_sec: float = 5.0,
        idle_timeout_sec: Optional[float] = None,
        max_active_flows: int = 50_000,
    ) -> None:
        self.flow_timeout_sec = flow_timeout_sec
        self.active_timeout_sec = flow_timeout_sec
        self.idle_timeout_sec = idle_timeout_sec if idle_timeout_sec is not None else flow_timeout_sec
        self.idle_split_sec = idle_split_sec
        self.max_active_flows = max_active_flows
        self._active_flows: Dict[Tuple[str, str, int, int, str], _FlowState] = {}
        self.evicted_flows_count: int = 0

    @property
    def active_flow_count(self) -> int:
        return len(self._active_flows)

    @staticmethod
    def _canonical_key(pkt: PacketRecord) -> Tuple[Tuple[str, str, int, int, str], bool]:
        fwd = (pkt.src_ip, pkt.dst_ip, pkt.src_port, pkt.dst_port, pkt.protocol)
        rev = (pkt.dst_ip, pkt.src_ip, pkt.dst_port, pkt.src_port, pkt.protocol)
        return (fwd, True) if fwd <= rev else (rev, False)

    def active_flows_snapshot(self, limit: int = 100) -> List[Dict[str, object]]:
        """Return a bounded snapshot of currently active flows for live monitoring UI."""
        rows: List[Dict[str, object]] = []
        for f in sorted(self._active_flows.values(), key=lambda x: x.last_ts, reverse=True)[:limit]:
            rows.append(
                {
                    "source_ip": f.src_ip,
                    "destination_ip": f.dst_ip,
                    "source_port": f.src_port,
                    "destination_port": f.dst_port,
                    "protocol": f.protocol,
                    "packet_count": len(f.fwd_sizes) + len(f.bwd_sizes),
                    "total_bytes": int(sum(f.fwd_sizes) + sum(f.bwd_sizes)),
                    "duration_us": round(max(0.0, (f.last_ts - f.start_ts) * 1_000_000.0), 1),
                    "retransmissions": f.retransmission_count,
                    "out_of_order": f.out_of_order_count,
                    "fragments": f.fragment_count,
                }
            )
        return rows

    def ingest_packet(self, pkt: PacketRecord) -> List[Dict[str, object]]:
        """Add packet to flow table and return any completed flows (FIN/RST or timeout)."""
        active_key, _ = self._canonical_key(pkt)
        completed: List[Dict[str, object]] = []

        if active_key in self._active_flows:
            flow = self._active_flows[active_key]
            is_forward = (
                pkt.src_ip == flow.src_ip
                and pkt.dst_ip == flow.dst_ip
                and pkt.src_port == flow.src_port
                and pkt.dst_port == flow.dst_port
            )
        else:
            # Enforce bounded flow table memory limit by evicting oldest flow if full
            if len(self._active_flows) >= self.max_active_flows:
                oldest_key = min(self._active_flows, key=lambda k: self._active_flows[k].last_ts)
                completed.append(self._finalize_flow(self._active_flows.pop(oldest_key)))
                self.evicted_flows_count += 1
            flow = _FlowState(
                src_ip=pkt.src_ip,
                dst_ip=pkt.dst_ip,
                src_port=pkt.src_port,
                dst_port=pkt.dst_port,
                protocol=pkt.protocol,
                start_ts=pkt.timestamp,
                last_ts=pkt.timestamp,
            )
            self._active_flows[active_key] = flow
            is_forward = True

        # Active or idle timeout exceeded before this packet -> finalize old flow and start a fresh one
        if (pkt.timestamp - flow.start_ts > self.active_timeout_sec) or (
            pkt.timestamp - flow.last_ts > self.idle_timeout_sec
        ):
            completed.append(self._finalize_flow(flow))
            flow = _FlowState(
                src_ip=pkt.src_ip,
                dst_ip=pkt.dst_ip,
                src_port=pkt.src_port,
                dst_port=pkt.dst_port,
                protocol=pkt.protocol,
                start_ts=pkt.timestamp,
                last_ts=pkt.timestamp,
            )
            self._active_flows[active_key] = flow
            is_forward = True

        # Active/Idle tracking & out-of-order timestamp handling
        if pkt.timestamp < flow.last_ts:
            flow.out_of_order_count += 1
        flow.start_ts = min(flow.start_ts, pkt.timestamp)
        gap = max(0.0, pkt.timestamp - flow._active_last)
        if gap > self.idle_split_sec:
            flow.active_durations.append(max(0.0, (flow._active_last - flow._active_start) * 1_000_000.0))
            flow.idle_durations.append(gap * 1_000_000.0)
            flow._active_start = pkt.timestamp
        flow._active_last = max(flow._active_last, pkt.timestamp)
        flow.last_ts = max(flow.last_ts, pkt.timestamp)

        if pkt.is_fragment:
            flow.fragment_count += 1

        flow.all_timestamps.append(pkt.timestamp)
        flow.all_sizes.append(pkt.payload_len)

        for k, v in pkt.tcp_flags.items():
            if k in flow.flag_counts:
                flow.flag_counts[k] += int(v)

        if is_forward:
            flow.fwd_sizes.append(pkt.payload_len)
            flow.fwd_timestamps.append(pkt.timestamp)
            flow.fwd_header_bytes += pkt.header_len
            flow.fwd_psh_flags += int(pkt.tcp_flags.get("PSH", 0))
            flow.fwd_urg_flags += int(pkt.tcp_flags.get("URG", 0))
            if flow.init_win_fwd < 0 and pkt.tcp_window > 0:
                flow.init_win_fwd = pkt.tcp_window
            if pkt.payload_len > 0:
                flow.act_data_pkt_fwd += 1
                if pkt.protocol == "TCP" and pkt.tcp_seq > 0:
                    if pkt.tcp_seq in flow.fwd_seen_seqs:
                        flow.retransmission_count += 1
                    else:
                        flow.fwd_seen_seqs.add(pkt.tcp_seq)
                        if flow.fwd_max_seq >= 0 and pkt.tcp_seq < flow.fwd_max_seq:
                            flow.out_of_order_count += 1
                        flow.fwd_max_seq = max(flow.fwd_max_seq, pkt.tcp_seq)
            if flow.min_seg_size_fwd == 0 or (pkt.header_len > 0 and pkt.header_len < flow.min_seg_size_fwd):
                flow.min_seg_size_fwd = pkt.header_len
        else:
            flow.bwd_sizes.append(pkt.payload_len)
            flow.bwd_timestamps.append(pkt.timestamp)
            flow.bwd_header_bytes += pkt.header_len
            flow.bwd_psh_flags += int(pkt.tcp_flags.get("PSH", 0))
            flow.bwd_urg_flags += int(pkt.tcp_flags.get("URG", 0))
            if flow.init_win_bwd < 0 and pkt.tcp_window > 0:
                flow.init_win_bwd = pkt.tcp_window
            if pkt.payload_len > 0 and pkt.protocol == "TCP" and pkt.tcp_seq > 0:
                if pkt.tcp_seq in flow.bwd_seen_seqs:
                    flow.retransmission_count += 1
                else:
                    flow.bwd_seen_seqs.add(pkt.tcp_seq)
                    if flow.bwd_max_seq >= 0 and pkt.tcp_seq < flow.bwd_max_seq:
                        flow.out_of_order_count += 1
                    flow.bwd_max_seq = max(flow.bwd_max_seq, pkt.tcp_seq)

        # Close TCP flow on FIN or RST
        if pkt.tcp_flags.get("FIN", 0) == 1 or pkt.tcp_flags.get("RST", 0) == 1:
            completed.append(self._finalize_flow(flow))
            self._active_flows.pop(active_key, None)

        return completed

    def flush_expired(self, current_ts: Optional[float] = None) -> List[Dict[str, object]]:
        """Flush all flows exceeding idle_timeout_sec or active_timeout_sec."""
        import time

        now = current_ts if current_ts is not None else time.time()
        expired_keys = [
            k
            for k, f in self._active_flows.items()
            if (now - f.last_ts) >= self.idle_timeout_sec or (now - f.start_ts) >= self.active_timeout_sec
        ]
        results = [self._finalize_flow(self._active_flows.pop(k)) for k in expired_keys]
        return results

    def flush_all(self) -> List[Dict[str, object]]:
        """Flush every active flow (e.g., on monitoring stop)."""
        results = [self._finalize_flow(f) for f in self._active_flows.values()]
        self._active_flows.clear()
        return results

    def _finalize_flow(self, flow: _FlowState) -> Dict[str, object]:
        duration_us = max(1.0, (flow.last_ts - flow.start_ts) * 1_000_000.0)
        duration_s = duration_us / 1_000_000.0

        fwd_cnt = len(flow.fwd_sizes)
        bwd_cnt = len(flow.bwd_sizes)
        total_cnt = fwd_cnt + bwd_cnt
        fwd_bytes = float(sum(flow.fwd_sizes))
        bwd_bytes = float(sum(flow.bwd_sizes))
        total_bytes = fwd_bytes + bwd_bytes

        fwd_max, fwd_min, fwd_mean, fwd_std = _safe_stats([float(x) for x in flow.fwd_sizes])
        bwd_max, bwd_min, bwd_mean, bwd_std = _safe_stats([float(x) for x in flow.bwd_sizes])
        all_max, all_min, all_mean, all_std = _safe_stats([float(x) for x in flow.all_sizes])

        flow_iats = _iats_us(flow.all_timestamps)
        fwd_iats = _iats_us(flow.fwd_timestamps)
        bwd_iats = _iats_us(flow.bwd_timestamps)

        f_iat_max, f_iat_min, f_iat_mean, f_iat_std = _safe_stats(flow_iats)
        fwd_iat_max, fwd_iat_min, fwd_iat_mean, fwd_iat_std = _safe_stats(fwd_iats)
        bwd_iat_max, bwd_iat_min, bwd_iat_mean, bwd_iat_std = _safe_stats(bwd_iats)

        act_max, act_min, act_mean, act_std = _safe_stats(flow.active_durations)
        idl_max, idl_min, idl_mean, idl_std = _safe_stats(flow.idle_durations)

        features: Dict[str, float] = {
            "Destination Port": float(flow.dst_port),
            "Flow Duration": float(duration_us),
            "Total Fwd Packets": float(fwd_cnt),
            "Total Backward Packets": float(bwd_cnt),
            "Total Length of Fwd Packets": fwd_bytes,
            "Total Length of Bwd Packets": bwd_bytes,
            "Fwd Packet Length Max": fwd_max,
            "Fwd Packet Length Min": fwd_min,
            "Fwd Packet Length Mean": fwd_mean,
            "Fwd Packet Length Std": fwd_std,
            "Bwd Packet Length Max": bwd_max,
            "Bwd Packet Length Min": bwd_min,
            "Bwd Packet Length Mean": bwd_mean,
            "Bwd Packet Length Std": bwd_std,
            "Flow Bytes/s": total_bytes / duration_s,
            "Flow Packets/s": total_cnt / duration_s,
            "Flow IAT Mean": f_iat_mean,
            "Flow IAT Std": f_iat_std,
            "Flow IAT Max": f_iat_max,
            "Flow IAT Min": f_iat_min,
            "Fwd IAT Total": float(sum(fwd_iats)),
            "Fwd IAT Mean": fwd_iat_mean,
            "Fwd IAT Std": fwd_iat_std,
            "Fwd IAT Max": fwd_iat_max,
            "Fwd IAT Min": fwd_iat_min,
            "Bwd IAT Total": float(sum(bwd_iats)),
            "Bwd IAT Mean": bwd_iat_mean,
            "Bwd IAT Std": bwd_iat_std,
            "Bwd IAT Max": bwd_iat_max,
            "Bwd IAT Min": bwd_iat_min,
            "Fwd PSH Flags": float(flow.fwd_psh_flags),
            "Bwd PSH Flags": float(flow.bwd_psh_flags),
            "Fwd URG Flags": float(flow.fwd_urg_flags),
            "Bwd URG Flags": float(flow.bwd_urg_flags),
            "Fwd Header Length": float(flow.fwd_header_bytes),
            "Bwd Header Length": float(flow.bwd_header_bytes),
            "Fwd Packets/s": fwd_cnt / duration_s,
            "Bwd Packets/s": bwd_cnt / duration_s,
            "Min Packet Length": all_min,
            "Max Packet Length": all_max,
            "Packet Length Mean": all_mean,
            "Packet Length Std": all_std,
            "Packet Length Variance": float(all_std ** 2),
            "FIN Flag Count": float(flow.flag_counts["FIN"]),
            "SYN Flag Count": float(flow.flag_counts["SYN"]),
            "RST Flag Count": float(flow.flag_counts["RST"]),
            "PSH Flag Count": float(flow.flag_counts["PSH"]),
            "ACK Flag Count": float(flow.flag_counts["ACK"]),
            "URG Flag Count": float(flow.flag_counts["URG"]),
            "CWE Flag Count": float(flow.flag_counts["CWE"]),
            "ECE Flag Count": float(flow.flag_counts["ECE"]),
            "Down/Up Ratio": float(bwd_cnt / fwd_cnt) if fwd_cnt > 0 else 0.0,
            "Average Packet Size": total_bytes / max(1, total_cnt),
            "Avg Fwd Segment Size": fwd_mean,
            "Avg Bwd Segment Size": bwd_mean,
            "Fwd Avg Bytes/Bulk": 0.0,
            "Fwd Avg Packets/Bulk": 0.0,
            "Fwd Avg Bulk Rate": 0.0,
            "Bwd Avg Bytes/Bulk": 0.0,
            "Bwd Avg Packets/Bulk": 0.0,
            "Bwd Avg Bulk Rate": 0.0,
            "Subflow Fwd Packets": float(fwd_cnt),
            "Subflow Fwd Bytes": fwd_bytes,
            "Subflow Bwd Packets": float(bwd_cnt),
            "Subflow Bwd Bytes": bwd_bytes,
            "Init_Win_bytes_forward": float(flow.init_win_fwd),
            "Init_Win_bytes_backward": float(flow.init_win_bwd),
            "act_data_pkt_fwd": float(flow.act_data_pkt_fwd),
            "min_seg_size_forward": float(flow.min_seg_size_fwd),
            "Active Mean": act_mean,
            "Active Std": act_std,
            "Active Max": act_max,
            "Active Min": act_min,
            "Idle Mean": idl_mean,
            "Idle Std": idl_std,
            "Idle Max": idl_max,
            "Idle Min": idl_min,
        }
        # Ensure exact key ordering matches CIC_FLOW_FEATURES
        ordered_features = {k: features[k] for k in CIC_FLOW_FEATURES}

        return {
            "source_ip": flow.src_ip,
            "destination_ip": flow.dst_ip,
            "source_port": flow.src_port,
            "destination_port": flow.dst_port,
            "protocol": flow.protocol,
            "packet_count": total_cnt,
            "total_bytes": int(total_bytes),
            "fwd_bytes": int(fwd_bytes),
            "bwd_bytes": int(bwd_bytes),
            "duration_us": duration_us,
            "retransmissions": flow.retransmission_count,
            "out_of_order": flow.out_of_order_count,
            "fragments": flow.fragment_count,
            "features": ordered_features,
        }
