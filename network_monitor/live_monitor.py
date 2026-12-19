"""Asynchronous live network monitoring and PCAP replay controller (non-blocking for FastAPI)."""

from __future__ import annotations

import asyncio
import logging
import queue
import time
from pathlib import Path
from typing import Any, Awaitable, Callable, Dict, Optional

import pandas as pd

from ai_engine.feature_extraction.network_features import CIC_FLOW_FEATURES
from network_monitor.capture_health import CaptureHealthMonitor
from network_monitor.packet_capture import (
    PacketCaptureEngine,
    check_capture_environment,
    discover_interfaces,
    parse_scapy_packet,
)
from network_monitor.traffic_analyser import TrafficAnalyser

logger = logging.getLogger(__name__)


class LiveMonitorController:
    """Manages live packet capture, PCAP replay, pause/resume, interface switching, and health."""

    def __init__(self, max_queue_size: int = 10_000) -> None:
        self.capture = PacketCaptureEngine(max_queue_size=max_queue_size)
        self.analyser = TrafficAnalyser(flow_timeout_sec=15.0)
        self.health_monitor = CaptureHealthMonitor(max_queue_size=max_queue_size)
        self.status: str = "STOPPED"
        self.mode: str = "NONE"  # "LIVE", "PCAP_REPLAY", "SAMPLE_REPLAY", or "NONE"
        self.interface: Optional[str] = None
        self.bpf_filter: Optional[str] = None
        self.session_id: Optional[int] = None
        self.started_at: Optional[float] = None
        self.last_error: Optional[str] = None
        self._task: Optional[asyncio.Task[None]] = None
        self._stop_requested: bool = False
        self._paused: bool = False

        # PCAP replay state
        self.replay_filename: Optional[str] = None
        self.replay_total_packets: int = 0
        self.replay_processed_packets: int = 0
        self.replay_speed_multiplier: float = 1.0

    def list_interfaces(self) -> list[dict[str, Any]]:
        return discover_interfaces()

    def environment_status(self) -> Dict[str, Any]:
        return check_capture_environment()

    def active_flows_snapshot(self, limit: int = 100) -> list[dict[str, Any]]:
        return self.analyser.flow_extractor.active_flows_snapshot(limit=limit)

    def pause(self) -> Dict[str, Any]:
        if self.status != "RUNNING":
            raise RuntimeError("Cannot pause: monitoring is not running.")
        self._paused = True
        if self.mode == "LIVE":
            self.capture.pause()
        self.status = "PAUSED"
        return self.get_status()

    def resume(self) -> Dict[str, Any]:
        if self.status != "PAUSED":
            raise RuntimeError("Cannot resume: monitoring is not paused.")
        self._paused = False
        if self.mode == "LIVE":
            self.capture.resume()
        self.status = "RUNNING"
        return self.get_status()

    def _data_source_label(self) -> str:
        if self.mode == "LIVE":
            return "LIVE_CAPTURE"
        if self.mode == "PCAP_REPLAY":
            return "PCAP_REPLAY"
        if self.mode == "SAMPLE_REPLAY":
            return "SYNTHETIC_DEMO"
        return "NONE"

    def get_status(self) -> Dict[str, Any]:
        snap = self.analyser.snapshot()
        self.health_monitor.max_queue_size = self.capture.max_queue_size
        self.health_monitor.started_at = self.started_at
        health = self.health_monitor.evaluate(
            status=self.status,
            mode=self.mode,
            queue_depth=self.capture.packet_queue.qsize(),
            packets_captured=snap["total_packets"],
            bytes_captured=snap["total_bytes"],
            packets_dropped_overflow=self.capture.packets_dropped_overflow,
            malformed_packets=self.capture.malformed_packets,
            active_flows=snap["active_flows"],
            max_active_flows=self.analyser.flow_extractor.max_active_flows,
            evicted_flows=self.analyser.flow_extractor.evicted_flows_count,
            last_error=self.last_error or self.capture.last_error,
        )
        replay_progress = (
            round((self.replay_processed_packets / max(1, self.replay_total_packets)) * 100.0, 1)
            if self.mode == "PCAP_REPLAY" and self.replay_total_packets > 0
            else 0.0
        )
        uptime = (
            round(time.time() - self.started_at, 1)
            if self.started_at and self.status in {"RUNNING", "PAUSED"}
            else 0.0
        )
        return {
            "status": self.status,
            "mode": self.mode,
            "data_source": self._data_source_label(),
            "is_synthetic_sample": self.mode == "SAMPLE_REPLAY",
            "interface": self.interface,
            "bpf_filter": self.bpf_filter,
            "session_id": self.session_id,
            "uptime_seconds": uptime,
            "packets_received": snap["total_packets"],
            "flows_generated": snap["flows_completed"],
            "dropped_packets": self.capture.packets_dropped_overflow,
            "packets_dropped_overflow": self.capture.packets_dropped_overflow,
            "malformed_packets": self.capture.malformed_packets,
            "queue_utilization_pct": health["queue_utilization_pct"],
            "packets_per_second": health["packets_per_second"],
            "bytes_per_second": health["bytes_per_second"],
            "evicted_flows": self.analyser.flow_extractor.evicted_flows_count,
            "last_error": self.last_error or self.capture.last_error,
            "capture_errors": [self.last_error or self.capture.last_error]
            if (self.last_error or self.capture.last_error)
            else [],
            "replay": {
                "filename": self.replay_filename,
                "total_packets": self.replay_total_packets,
                "processed_packets": self.replay_processed_packets,
                "progress_pct": replay_progress,
                "speed_multiplier": self.replay_speed_multiplier,
            },
            "capture_health": health,
            **snap,
        }

    async def start(
        self,
        interface: Optional[str],
        on_flow_async: Callable[[Dict[str, Any]], Awaitable[None]],
        use_sample_mode: bool = False,
        sample_csv_path: Optional[Path] = None,
        session_id: Optional[int] = None,
        bpf_filter: Optional[str] = None,
        max_queue_size: Optional[int] = None,
        active_timeout_sec: float = 15.0,
        idle_timeout_sec: float = 15.0,
    ) -> Dict[str, Any]:
        if self.status in {"RUNNING", "PAUSED"}:
            raise RuntimeError("Monitoring session is already running.")

        if max_queue_size is not None:
            self.capture.reconfigure_queue(max_queue_size)

        self.analyser = TrafficAnalyser(flow_timeout_sec=active_timeout_sec)
        self.analyser.flow_extractor.idle_timeout_sec = idle_timeout_sec
        self.last_error = None
        self.session_id = session_id
        self._stop_requested = False
        self._paused = False
        self.replay_filename = None
        self.replay_total_packets = 0
        self.replay_processed_packets = 0

        if use_sample_mode:
            if sample_csv_path is None or not sample_csv_path.exists():
                raise FileNotFoundError("Synthetic sample dataset not found for sample replay mode.")
            self.mode = "SAMPLE_REPLAY"
            self.interface = interface or "SAMPLE_DATASET_REPLAY"
            self.bpf_filter = None
            self.status = "RUNNING"
            self.started_at = time.time()
            self._task = asyncio.create_task(self._sample_loop(sample_csv_path, on_flow_async))
            return self.get_status()

        if not interface:
            raise ValueError("Network interface name is required for live packet capture.")

        self.capture.start(interface, bpf_filter=bpf_filter)
        self.mode = "LIVE"
        self.interface = interface
        self.bpf_filter = self.capture.bpf_filter
        self.status = "RUNNING"
        self.started_at = time.time()
        self._task = asyncio.create_task(self._live_loop(on_flow_async))
        return self.get_status()

    async def start_pcap_replay(
        self,
        pcap_path: Path,
        on_flow_async: Callable[[Dict[str, Any]], Awaitable[None]],
        speed_multiplier: float = 1.0,
        session_id: Optional[int] = None,
    ) -> Dict[str, Any]:
        if self.status in {"RUNNING", "PAUSED"}:
            raise RuntimeError("Stop current monitoring session before starting PCAP replay.")

        from scapy.all import rdpcap

        try:
            packets = rdpcap(str(pcap_path))
        except Exception as exc:
            raise ValueError(f"Invalid or unreadable PCAP/PCAPNG file: {exc}") from exc

        if len(packets) == 0:
            raise ValueError("PCAP file contains 0 packets.")

        self.analyser = TrafficAnalyser(flow_timeout_sec=120.0)
        self.last_error = None
        self.session_id = session_id
        self._stop_requested = False
        self._paused = False
        self.mode = "PCAP_REPLAY"
        self.interface = f"PCAP:{pcap_path.name}"
        self.bpf_filter = None
        self.replay_filename = pcap_path.name
        self.replay_total_packets = len(packets)
        self.replay_processed_packets = 0
        self.replay_speed_multiplier = max(0.0, float(speed_multiplier))
        self.status = "RUNNING"
        self.started_at = time.time()
        self._task = asyncio.create_task(self._pcap_loop(packets, on_flow_async))
        return self.get_status()

    async def switch_interface(
        self,
        interface: str,
        on_flow_async: Callable[[Dict[str, Any]], Awaitable[None]],
        bpf_filter: Optional[str] = None,
        session_id: Optional[int] = None,
    ) -> Dict[str, Any]:
        if self.status in {"RUNNING", "PAUSED"}:
            await self.stop()
        return await self.start(
            interface=interface,
            on_flow_async=on_flow_async,
            use_sample_mode=False,
            session_id=session_id,
            bpf_filter=bpf_filter,
        )

    async def stop(self) -> Dict[str, Any]:
        self._stop_requested = True
        if self.mode == "LIVE":
            self.capture.stop()
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None
        # Flush remaining active flows
        self.analyser.flow_extractor.flush_all()
        self.status = "STOPPED"
        return self.get_status()

    async def _pcap_loop(
        self,
        packets: Any,
        on_flow_async: Callable[[Dict[str, Any]], Awaitable[None]],
    ) -> None:
        try:
            prev_ts: Optional[float] = None
            for pkt in packets:
                if self._stop_requested:
                    break
                while self._paused and not self._stop_requested:
                    await asyncio.sleep(0.1)
                if self._stop_requested:
                    break

                rec = parse_scapy_packet(pkt)
                self.replay_processed_packets += 1
                if rec is None:
                    self.capture.malformed_packets += 1
                    continue

                if prev_ts is not None and self.replay_speed_multiplier > 0:
                    delta = max(0.0, rec.timestamp - prev_ts) / self.replay_speed_multiplier
                    if delta > 0:
                        await asyncio.sleep(min(delta, 0.5))
                prev_ts = rec.timestamp

                completed: list[dict[str, Any]] = []
                self.analyser.process_packet(rec, lambda f: completed.append(f))
                for flow in completed:
                    flow["is_synthetic_sample"] = False
                    flow["data_source"] = "PCAP_REPLAY"
                    await on_flow_async(flow)

                if self.replay_processed_packets % 25 == 0:
                    await asyncio.sleep(0)

            # Flush remaining flows at end of PCAP
            for flow in self.analyser.flow_extractor.flush_all():
                self.analyser.flows_completed += 1
                flow["is_synthetic_sample"] = False
                flow["data_source"] = "PCAP_REPLAY"
                await on_flow_async(flow)
            self.status = "STOPPED"
        except asyncio.CancelledError:
            pass
        except Exception as exc:
            logger.exception("PCAP replay loop failed: %s", exc)
            self.last_error = str(exc)
            self.status = "ERROR"

    async def _live_loop(self, on_flow_async: Callable[[Dict[str, Any]], Awaitable[None]]) -> None:
        last_flush = time.time()
        try:
            while not self._stop_requested:
                drained = 0
                completed_flows: list[dict[str, Any]] = []
                while drained < 200:
                    try:
                        pkt = self.capture.packet_queue.get_nowait()
                    except queue.Empty:
                        break
                    self.analyser.process_packet(pkt, lambda f: completed_flows.append(f))
                    drained += 1

                if time.time() - last_flush >= 5.0:
                    for flow in self.analyser.flow_extractor.flush_expired():
                        self.analyser.flows_completed += 1
                        completed_flows.append(flow)
                    last_flush = time.time()

                for flow in completed_flows:
                    flow["is_synthetic_sample"] = False
                    flow["data_source"] = "LIVE_CAPTURE"
                    await on_flow_async(flow)

                await asyncio.sleep(0.15)
        except asyncio.CancelledError:
            pass
        except Exception as exc:
            logger.exception("Live monitoring loop failed: %s", exc)
            self.last_error = str(exc)
            self.status = "ERROR"

    async def _sample_loop(
        self,
        sample_csv_path: Path,
        on_flow_async: Callable[[Dict[str, Any]], Awaitable[None]],
    ) -> None:
        """Explicitly labelled development/test sample replay (never disguised as live traffic)."""
        try:
            df = pd.read_csv(sample_csv_path)
            idx = 0
            while not self._stop_requested and len(df) > 0:
                if self._paused:
                    await asyncio.sleep(0.5)
                    continue
                row = df.iloc[idx % len(df)]
                features = {col: float(row[col]) for col in CIC_FLOW_FEATURES if col in df.columns}
                flow = {
                    "source_ip": f"10.0.0.{(idx % 20) + 10}",
                    "destination_ip": "10.0.0.1",
                    "source_port": 40000 + (idx % 1000),
                    "destination_port": int(features.get("Destination Port", 80)),
                    "protocol": "TCP",
                    "packet_count": int(features.get("Total Fwd Packets", 1) + features.get("Total Backward Packets", 0)),
                    "total_bytes": int(features.get("Total Length of Fwd Packets", 0) + features.get("Total Length of Bwd Packets", 0)),
                    "features": features,
                    "is_synthetic_sample": True,
                    "data_source": "SYNTHETIC_DEMO",
                    "sample_ground_truth": str(row.get("Label", "UNKNOWN")),
                }
                self.analyser.total_packets += max(1, flow["packet_count"])
                self.analyser.total_bytes += max(64, flow["total_bytes"])
                self.analyser.incoming_bytes += max(64, flow["total_bytes"])
                self.analyser.flows_completed += 1
                self.analyser.protocol_counts["TCP"] += 1
                await on_flow_async(flow)
                idx += 1
                await asyncio.sleep(1.5)
        except asyncio.CancelledError:
            pass
        except Exception as exc:
            logger.exception("Sample replay loop error: %s", exc)
            self.last_error = str(exc)
            self.status = "ERROR"
