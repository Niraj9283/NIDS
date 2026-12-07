"""Asynchronous live network monitoring controller (non-blocking for FastAPI)."""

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
from network_monitor.packet_capture import PacketCaptureEngine, discover_interfaces
from network_monitor.traffic_analyser import TrafficAnalyser

logger = logging.getLogger(__name__)


class LiveMonitorController:
    """Manages explicit user-initiated packet capture, pause/resume, health, or sample replay."""

    def __init__(self, max_queue_size: int = 10_000) -> None:
        self.capture = PacketCaptureEngine(max_queue_size=max_queue_size)
        self.analyser = TrafficAnalyser(flow_timeout_sec=15.0)
        self.health_monitor = CaptureHealthMonitor(max_queue_size=max_queue_size)
        self.status: str = "STOPPED"
        self.mode: str = "NONE"  # "LIVE" or "SAMPLE_REPLAY" or "NONE"
        self.interface: Optional[str] = None
        self.session_id: Optional[int] = None
        self.started_at: Optional[float] = None
        self.last_error: Optional[str] = None
        self._task: Optional[asyncio.Task[None]] = None
        self._stop_requested: bool = False
        self._paused: bool = False

    def list_interfaces(self) -> list[dict[str, Any]]:
        return discover_interfaces()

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

    def get_status(self) -> Dict[str, Any]:
        snap = self.analyser.snapshot()
        self.health_monitor.started_at = self.started_at
        health = self.health_monitor.evaluate(
            status=self.status,
            mode=self.mode,
            queue_depth=self.capture.packet_queue.qsize(),
            packets_captured=snap["total_packets"],
            packets_dropped_overflow=self.capture.packets_dropped_overflow,
            malformed_packets=self.capture.malformed_packets,
            active_flows=snap["active_flows"],
            max_active_flows=self.analyser.flow_extractor.max_active_flows,
            last_error=self.last_error or self.capture.last_error,
        )
        return {
            "status": self.status,
            "mode": self.mode,
            "is_synthetic_sample": self.mode == "SAMPLE_REPLAY",
            "interface": self.interface,
            "session_id": self.session_id,
            "uptime_seconds": round(time.time() - self.started_at, 1) if self.started_at and self.status in {"RUNNING", "PAUSED"} else 0.0,
            "packets_dropped_overflow": self.capture.packets_dropped_overflow,
            "malformed_packets": self.capture.malformed_packets,
            "evicted_flows": self.analyser.flow_extractor.evicted_flows_count,
            "last_error": self.last_error or self.capture.last_error,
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
    ) -> Dict[str, Any]:
        if self.status == "RUNNING":
            raise RuntimeError("Monitoring session is already running.")

        self.analyser = TrafficAnalyser(flow_timeout_sec=15.0)
        self.last_error = None
        self.session_id = session_id
        self._stop_requested = False
        self._paused = False

        if use_sample_mode:
            if sample_csv_path is None or not sample_csv_path.exists():
                raise FileNotFoundError("Synthetic sample dataset not found for sample replay mode.")
            self.mode = "SAMPLE_REPLAY"
            self.interface = interface or "SAMPLE_DATASET_REPLAY"
            self.status = "RUNNING"
            self.started_at = time.time()
            self._task = asyncio.create_task(self._sample_loop(sample_csv_path, on_flow_async))
            return self.get_status()

        if not interface:
            raise ValueError("Network interface name is required for live packet capture.")

        self.capture.start(interface)
        self.mode = "LIVE"
        self.interface = interface
        self.status = "RUNNING"
        self.started_at = time.time()
        self._task = asyncio.create_task(self._live_loop(on_flow_async))
        return self.get_status()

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
