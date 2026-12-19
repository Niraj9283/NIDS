"""Concept drift detection (ADWIN-style) and multi-window host behavioural intelligence."""

from __future__ import annotations

import math
import time
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Deque, Dict, List, Optional

from ai_engine.risk_scoring import calculate_hybrid_risk  # noqa: F401


DRIFT_RESPONSE_STAGES = (
    "WARNING",
    "CONFIRMED",
    "ANALYST_NOTIFIED",
    "INVESTIGATING",
    "DATASET_COLLECTED",
    "MODEL_EVALUATED",
    "RETRAINING_RECOMMENDED",
    "MODEL_APPROVED",
    "MODEL_DEPLOYED",
    "ROLLED_BACK",
)


@dataclass
class DriftSignal:
    metric_name: str
    drifted: bool
    baseline_mean: float
    recent_mean: float
    z_score: float
    sample_count: int
    message: str
    response_stage: str = "WARNING"
    auto_redeploy_blocked: bool = True


class ADWINStreamMonitor:
    """Adaptive windowing change detector comparing recent sub-window vs reference window."""

    def __init__(self, max_window: int = 400, min_subwindow: int = 30, delta: float = 0.01) -> None:
        self.max_window = max_window
        self.min_subwindow = min_subwindow
        self.delta = delta
        self._series: Dict[str, Deque[float]] = defaultdict(lambda: deque(maxlen=max_window))
        self.drift_events: List[Dict[str, Any]] = []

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

        crit = math.sqrt(2.0 * math.log(2.0 / self.delta))
        drifted = z >= crit and abs(m1 - m0) > 0.05
        if drifted:
            self._series[metric_name] = deque(w1, maxlen=self.max_window)
            sig = DriftSignal(
                metric_name=metric_name,
                drifted=True,
                baseline_mean=round(m0, 4),
                recent_mean=round(m1, 4),
                z_score=round(z, 3),
                sample_count=n,
                message=(
                    f"Distribution shift detected on '{metric_name}': "
                    f"baseline mean {m0:.3f} shifted to {m1:.3f} (z={z:.2f}). "
                    "Requires analyst investigation; does not automatically indicate an attack or trigger auto-deployment."
                ),
            )
            self.drift_events.append(
                {
                    "id": len(self.drift_events) + 1,
                    "metric_name": sig.metric_name,
                    "baseline_mean": sig.baseline_mean,
                    "recent_mean": sig.recent_mean,
                    "z_score": sig.z_score,
                    "sample_count": sig.sample_count,
                    "message": sig.message,
                    "response_stage": "WARNING",
                    "auto_redeploy_blocked": True,
                    "updated_by": "system",
                }
            )
            return sig
        return None

    def record_operational_observation(
        self,
        feature_values: Optional[Dict[str, float]] = None,
        prediction_is_attack: Optional[bool] = None,
        anomaly_score: Optional[float] = None,
        confidence: Optional[float] = None,
        ground_truth_is_attack: Optional[bool] = None,
    ) -> List[DriftSignal]:
        """Monitor feature, prediction, anomaly, confidence, and delayed ground-truth streams."""
        signals: List[DriftSignal] = []
        if feature_values:
            for fname, val in feature_values.items():
                if math.isfinite(val):
                    sig = self.update(f"feature:{fname}", float(val))
                    if sig:
                        signals.append(sig)
        if prediction_is_attack is not None:
            sig = self.update("prediction_attack_rate", 1.0 if prediction_is_attack else 0.0)
            if sig:
                signals.append(sig)
        if anomaly_score is not None and math.isfinite(anomaly_score):
            sig = self.update("anomaly_score", float(anomaly_score))
            if sig:
                signals.append(sig)
        if confidence is not None and math.isfinite(confidence):
            sig = self.update("detection_confidence", float(confidence))
            if sig:
                signals.append(sig)
        if ground_truth_is_attack is not None and prediction_is_attack is not None:
            correct = 1.0 if bool(ground_truth_is_attack) == bool(prediction_is_attack) else 0.0
            sig = self.update("ground_truth_accuracy", correct)
            if sig:
                signals.append(sig)
        return signals

    def transition_drift_response(
        self,
        event_id: int,
        target_stage: str,
        actor_username: str,
        notes: str = "",
    ) -> Dict[str, Any]:
        stage = target_stage.upper()
        if stage not in DRIFT_RESPONSE_STAGES:
            raise ValueError(f"Unsupported drift response stage '{target_stage}'.")
        for ev in self.drift_events:
            if ev["id"] == event_id:
                ev["response_stage"] = stage
                ev["updated_by"] = actor_username
                if notes:
                    ev["notes"] = notes
                return ev
        raise ValueError(f"Drift event #{event_id} not found.")

    def status(self) -> Dict[str, Any]:
        warnings_cnt = sum(1 for e in self.drift_events if e["response_stage"] in {"WARNING", "CONFIRMED"})
        return {
            "status": "DRIFT_WARNING" if warnings_cnt > 0 else ("MONITORING" if self._series else "IDLE"),
            "drift_warnings_count": warnings_cnt,
            "metrics_tracked": list(self._series.keys()),
            "sample_counts": {k: len(v) for k, v in self._series.items()},
            "events": list(self.drift_events[-50:]),
        }


@dataclass
class _HostFlowEvent:
    timestamp: float
    dst_ip: str
    dst_port: int
    protocol: str
    packet_rate: float
    byte_rate: float
    avg_pkt_size: float
    duration_us: float
    inbound_bytes: float
    outbound_bytes: float
    failed_conn: bool
    suspicious: bool
    hour_utc: int


@dataclass
class _HostBaselineState:
    avg_pkt_rate: float = 0.0
    avg_byte_rate: float = 0.0
    avg_outbound_bytes: float = 0.0
    avg_dst_count: float = 1.0
    count: int = 0
    lifecycle_stage: str = "INITIAL_OBSERVATION"
    frozen: bool = False
    protocols_seen: set[str] = field(default_factory=set)
    hours_seen: set[int] = field(default_factory=set)
    history: List[Dict[str, Any]] = field(default_factory=list)


class BehaviouralWindowAnalyzer:
    """Analyses per-host and global network behaviour across 10s, 30s, 1m, 5m, 1h, and 24h windows."""

    WINDOWS_SEC: Dict[str, int] = {
        "10s": 10,
        "30s": 30,
        "1m": 60,
        "5m": 300,
        "1h": 3600,
        "24h": 86400,
    }

    def __init__(self, max_events: int = 20_000, min_baseline_samples: int = 5) -> None:
        self._events: Deque[tuple[str, _HostFlowEvent]] = deque(maxlen=max_events)
        self._host_baselines: Dict[str, _HostBaselineState] = {}
        self.min_baseline_samples = max(2, int(min_baseline_samples))

    def _snapshot_baseline(self, base: _HostBaselineState) -> None:
        base.history.append(
            {
                "avg_pkt_rate": base.avg_pkt_rate,
                "avg_byte_rate": base.avg_byte_rate,
                "avg_outbound_bytes": base.avg_outbound_bytes,
                "count": base.count,
                "lifecycle_stage": base.lifecycle_stage,
                "protocols_seen": sorted(base.protocols_seen),
                "hours_seen": sorted(base.hours_seen),
            }
        )
        if len(base.history) > 10:
            del base.history[:-10]

    def freeze_baseline(self, host_ip: str) -> Dict[str, Any]:
        base = self._host_baselines.setdefault(host_ip, _HostBaselineState())
        self._snapshot_baseline(base)
        base.frozen = True
        base.lifecycle_stage = "FROZEN"
        return {"host_ip": host_ip, "lifecycle_stage": base.lifecycle_stage, "frozen": True}

    def approve_baseline(self, host_ip: str) -> Dict[str, Any]:
        base = self._host_baselines.setdefault(host_ip, _HostBaselineState())
        self._snapshot_baseline(base)
        base.frozen = False
        base.lifecycle_stage = "ACTIVE_MONITORING" if base.count >= self.min_baseline_samples else "BASELINE_ESTABLISHED"
        return {"host_ip": host_ip, "lifecycle_stage": base.lifecycle_stage, "frozen": False}

    def rollback_baseline(self, host_ip: str) -> Dict[str, Any]:
        base = self._host_baselines.get(host_ip)
        if base is None or not base.history:
            raise ValueError(f"No prior baseline snapshot available for '{host_ip}'.")
        prev = base.history.pop()
        base.avg_pkt_rate = float(prev["avg_pkt_rate"])
        base.avg_byte_rate = float(prev["avg_byte_rate"])
        base.avg_outbound_bytes = float(prev["avg_outbound_bytes"])
        base.count = int(prev["count"])
        base.lifecycle_stage = str(prev["lifecycle_stage"])
        base.protocols_seen = set(prev["protocols_seen"])
        base.hours_seen = set(prev["hours_seen"])
        base.frozen = False
        return {"host_ip": host_ip, "lifecycle_stage": base.lifecycle_stage, "count": base.count}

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
        failed = syn >= 1.0 and rst >= 1.0 and ack <= 1.0

        fwd_bytes = float(features.get("Total Length of Fwd Packets", 0.0) or 0.0)
        bwd_bytes = float(features.get("Total Length of Bwd Packets", 0.0) or 0.0)
        avg_pkt_size = float(features.get("Average Packet Size", 0.0) or 0.0)
        hour_utc = datetime.fromtimestamp(ts, tz=timezone.utc).hour

        ev = _HostFlowEvent(
            timestamp=ts,
            dst_ip=destination_ip,
            dst_port=destination_port,
            protocol=protocol.upper(),
            packet_rate=float(features.get("Flow Packets/s", 0.0) or 0.0),
            byte_rate=float(features.get("Flow Bytes/s", 0.0) or 0.0),
            avg_pkt_size=avg_pkt_size,
            duration_us=float(features.get("Flow Duration", 0.0) or 0.0),
            inbound_bytes=bwd_bytes,
            outbound_bytes=fwd_bytes,
            failed_conn=failed,
            suspicious=suspicious,
            hour_utc=hour_utc,
        )
        self._events.append((source_ip, ev))

        base = self._host_baselines.get(source_ip)
        if base is None:
            base = _HostBaselineState(
                avg_pkt_rate=ev.packet_rate,
                avg_byte_rate=ev.byte_rate,
                avg_outbound_bytes=ev.outbound_bytes,
                count=0,
            )
            self._host_baselines[source_ip] = base

        # Contamination guard: never update trusted baseline with suspicious traffic or when frozen
        if not suspicious and not base.frozen:
            if base.count == 0:
                base.avg_pkt_rate = ev.packet_rate
                base.avg_byte_rate = ev.byte_rate
                base.avg_outbound_bytes = ev.outbound_bytes
                base.count = 1
            else:
                base.count += 1
                alpha = min(0.2, 1.0 / base.count)
                base.avg_pkt_rate = (1.0 - alpha) * base.avg_pkt_rate + alpha * ev.packet_rate
                base.avg_byte_rate = (1.0 - alpha) * base.avg_byte_rate + alpha * ev.byte_rate
                base.avg_outbound_bytes = (1.0 - alpha) * base.avg_outbound_bytes + alpha * ev.outbound_bytes
            base.protocols_seen.add(ev.protocol)
            base.hours_seen.add(ev.hour_utc)
            if base.count >= self.min_baseline_samples:
                if base.lifecycle_stage == "INITIAL_OBSERVATION":
                    self._snapshot_baseline(base)
                    base.lifecycle_stage = "ACTIVE_MONITORING"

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
        in_bytes = sum(ev.inbound_bytes for _, ev in recent)
        out_bytes = sum(ev.outbound_bytes for _, ev in recent)

        return {
            "window": window_key,
            "total_flows": len(recent),
            "unique_source_ips": unique_sources,
            "unique_destination_ips": unique_dsts,
            "unique_destination_ports": unique_ports,
            "failed_connection_patterns": failed_cnt,
            "suspicious_flows": susp_cnt,
            "inbound_bytes": round(in_bytes, 1),
            "outbound_bytes": round(out_bytes, 1),
            "protocol_distribution": dict(protos),
            "avg_packet_rate": round(sum(ev.packet_rate for _, ev in recent) / max(1, len(recent)), 2),
        }

    def host_summary(self, source_ip: str, window_key: str = "1m", now: Optional[float] = None) -> Dict[str, Any]:
        sec = self.WINDOWS_SEC.get(window_key, 60)
        ref = now or time.time()
        cutoff = ref - sec
        host_events = [ev for ip, ev in self._events if ip == source_ip and ev.timestamp >= cutoff]
        base = self._host_baselines.get(source_ip, _HostBaselineState())
        reliable = base.count >= self.min_baseline_samples

        curr_pkt_rate = sum(ev.packet_rate for ev in host_events) / max(1, len(host_events))
        curr_byte_rate = sum(ev.byte_rate for ev in host_events) / max(1, len(host_events))
        curr_out_bytes = sum(ev.outbound_bytes for ev in host_events) / max(1, len(host_events))
        curr_in_bytes = sum(ev.inbound_bytes for ev in host_events) / max(1, len(host_events))
        avg_pkt_size = sum(ev.avg_pkt_size for ev in host_events) / max(1, len(host_events))
        avg_dur = sum(ev.duration_us for ev in host_events) / max(1, len(host_events))

        spike_ratio = curr_pkt_rate / max(1.0, base.avg_pkt_rate) if reliable else 1.0
        vol_ratio = curr_byte_rate / max(1.0, base.avg_byte_rate) if reliable else 1.0
        out_ratio = curr_out_bytes / max(1.0, base.avg_outbound_bytes) if reliable else 1.0

        unique_ports = len({ev.dst_port for ev in host_events})
        unique_dsts = len({ev.dst_ip for ev in host_events})
        failed_cnt = sum(1 for ev in host_events if ev.failed_conn)
        susp_cnt = sum(1 for ev in host_events if ev.suspicious)
        protos = dict(Counter(ev.protocol for ev in host_events))

        deviations: List[str] = []
        if unique_ports >= 10:
            deviations.append(f"Port scanning behaviour: {unique_ports} unique destination ports in {window_key}")
        if failed_cnt >= 5:
            deviations.append(f"Repeated connection failures: {failed_cnt} SYN-RST attempts in {window_key}")
        if reliable and spike_ratio >= 4.0 and curr_pkt_rate > 500:
            deviations.append(f"Sudden connection/packet spike: {spike_ratio:.1f}x baseline ({curr_pkt_rate:.0f} pps)")
        if reliable and out_ratio >= 4.0 and curr_out_bytes > 5_000:
            deviations.append(f"Unusual outbound communication: {out_ratio:.1f}x baseline outbound bytes")
        if unique_dsts >= 8:
            deviations.append(f"Destination diversity increase: {unique_dsts} unique destinations in {window_key}")
        if reliable and vol_ratio >= 4.0 and curr_byte_rate > 10_000:
            deviations.append(f"Unusual traffic volume: {vol_ratio:.1f}x baseline byte rate")
        if reliable and base.protocols_seen:
            unseen_protos = [p for p in protos if p not in base.protocols_seen]
            if unseen_protos:
                deviations.append(f"Unusual protocol change: {unseen_protos} not in established baseline")
        if reliable and base.hours_seen and host_events:
            unseen_hours = sorted({ev.hour_utc for ev in host_events if ev.hour_utc not in base.hours_seen})
            if unseen_hours:
                deviations.append(f"Unusual activity time: UTC hour(s) {unseen_hours} outside baseline")

        return {
            "source_ip": source_ip,
            "window": window_key,
            "connection_frequency": len(host_events),
            "unique_destination_ips": unique_dsts,
            "unique_destination_ports": unique_ports,
            "protocol_distribution": protos,
            "avg_packet_size": round(avg_pkt_size, 2),
            "avg_flow_duration_us": round(avg_dur, 2),
            "inbound_bytes": round(curr_in_bytes, 1),
            "outbound_bytes": round(curr_out_bytes, 1),
            "failed_connection_patterns": failed_cnt,
            "suspicious_events": susp_cnt,
            "baseline_pkt_rate": round(base.avg_pkt_rate, 2),
            "current_pkt_rate": round(curr_pkt_rate, 2),
            "baseline_samples": base.count,
            "baseline_reliable": reliable,
            "lifecycle_stage": base.lifecycle_stage,
            "baseline_frozen": base.frozen,
            "deviation_flags": deviations,
        }

    def all_host_profiles(self, window_key: str = "5m") -> List[Dict[str, Any]]:
        now = time.time()
        hosts = sorted({ip for ip, _ in self._events})
        return [self.host_summary(ip, window_key=window_key, now=now) for ip in hosts]
