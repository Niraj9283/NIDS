"""System health, hardware metrics (CPU, RAM, Disk, GPU), worker/model/queue health, and audit/system logs."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, Dict

import psutil
from fastapi import APIRouter, Depends
from sqlalchemy import desc, text
from sqlalchemy.orm import Session

from backend.app.database import models
from backend.app.database.connection import get_db
from backend.app.dependencies import require_any_authenticated, require_super_admin
from backend.app.observability import (
    get_api_latency_stats,
    get_system_history,
    record_system_snapshot,
)
from backend.app.routes.monitoring import monitor_controller
from backend.app.services.model_manager import model_manager
from backend.app.websocket.manager import ws_manager

router = APIRouter(prefix="/api/system", tags=["System Health"])
logger = logging.getLogger(__name__)


def _classify_overall_status(
    db_ok: bool,
    capture_health: Dict[str, Any],
    models_loaded: Dict[str, bool],
) -> str:
    if not db_ok:
        return "UNAVAILABLE"
    queue_pct = float(capture_health.get("queue_utilization_pct", 0.0) or 0.0)
    loss_pct = float(capture_health.get("packet_loss_pct", 0.0) or 0.0)
    worker_status = str(capture_health.get("worker_status", "IDLE")).upper()
    any_model_missing = not all(bool(v) for k, v in models_loaded.items() if k != "pipeline") or not models_loaded.get("pipeline", True)
    if queue_pct >= 80.0 or loss_pct >= 5.0 or worker_status == "ERROR" or any_model_missing:
        return "DEGRADED"
    return "HEALTHY"


@router.get("/health")
def system_health(
    _user: models.User = Depends(require_any_authenticated),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    db_ok = True
    try:
        db.execute(text("SELECT 1"))
    except Exception as exc:
        logger.error(
            "Database health check failed: %s",
            exc,
            extra={"error_category": "DATABASE_UNAVAILABLE"},
        )
        db_ok = False

    mon = monitor_controller.get_status()
    capture_health = mon.get("capture_health", {})
    avail = model_manager.availability()
    overall = _classify_overall_status(db_ok, capture_health, avail)

    model_statuses = model_manager.get_model_statuses(db=db) if db_ok else model_manager.get_model_statuses()
    latencies = [
        m["inference_latency"]["ms_per_sample"]
        for m in model_statuses
        if m.get("inference_latency") and m["inference_latency"].get("ms_per_sample") is not None
    ]
    avg_inference_ms = round(sum(latencies) / len(latencies), 4) if latencies else 0.0

    return {
        "overall_status": overall,
        "backend_status": "HEALTHY" if overall == "HEALTHY" else overall,
        "database_status": "CONNECTED" if db_ok else "UNAVAILABLE",
        "packet_capture_status": mon.get("status", "STOPPED"),
        "flow_worker_status": capture_health.get("worker_status", "IDLE"),
        "ai_inference_status": "HEALTHY" if any(avail.values()) else "DEGRADED",
        "websocket_connections": {
            "total": ws_manager.active_count(),
            "monitoring": ws_manager.active_count("monitoring"),
            "alerts": ws_manager.active_count("alerts"),
            "dashboard": ws_manager.active_count("dashboard"),
        },
        "queue_utilization_pct": float(capture_health.get("queue_utilization_pct", 0.0) or 0.0),
        "processing_throughput_pps": float(mon.get("packets_per_sec", 0.0) or 0.0),
        "api_response_time_ms": get_api_latency_stats(),
        "inference_latency_ms": avg_inference_ms,
        "capture_worker": capture_health,
        "models_loaded": avail,
    }


@router.get("/metrics")
def system_metrics(_user: models.User = Depends(require_any_authenticated)) -> Dict[str, Any]:
    mem = psutil.virtual_memory()
    cpu_pct = psutil.cpu_percent(interval=0.05)
    disk = psutil.disk_usage(str(Path(".").resolve()))
    gpu_info: Dict[str, Any] = {"cuda_available": False, "device_name": None}
    try:
        import torch

        gpu_info["cuda_available"] = bool(torch.cuda.is_available())
        if gpu_info["cuda_available"]:
            gpu_info["device_name"] = torch.cuda.get_device_name(0)
    except Exception as exc:
        logger.debug("CUDA device query unavailable: %s", exc)

    mon = monitor_controller.get_status()
    capture_health = mon.get("capture_health", {})
    api_stats = get_api_latency_stats()
    snapshot = {
        "cpu_percent": cpu_pct,
        "memory_percent": mem.percent,
        "disk_percent": disk.percent,
        "queue_utilization_pct": float(capture_health.get("queue_utilization_pct", 0.0) or 0.0),
        "api_avg_ms": api_stats["avg_ms"],
    }
    record_system_snapshot(snapshot)

    return {
        "cpu_percent": cpu_pct,
        "cpu_cores": psutil.cpu_count(logical=True),
        "memory_total_mb": round(mem.total / (1024 * 1024), 1),
        "memory_used_mb": round(mem.used / (1024 * 1024), 1),
        "memory_percent": mem.percent,
        "disk_total_gb": round(disk.total / (1024**3), 2),
        "disk_used_gb": round(disk.used / (1024**3), 2),
        "disk_percent": disk.percent,
        "api_response_time_ms": api_stats,
        "processing_throughput_pps": float(mon.get("packets_per_sec", 0.0) or 0.0),
        "gpu": gpu_info,
        "capture_health": capture_health,
    }


@router.get("/performance-history")
def system_performance_history(_user: models.User = Depends(require_any_authenticated)) -> Dict[str, Any]:
    return {"items": get_system_history()}


@router.get("/logs")
def system_logs(
    _user: models.User = Depends(require_super_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    sys_logs = db.query(models.SystemLog).order_by(desc(models.SystemLog.created_at)).limit(50).all()
    audit_logs = db.query(models.AuditLog).order_by(desc(models.AuditLog.created_at)).limit(50).all()
    return {
        "system_logs": [
            {
                "id": l.id,
                "level": l.level,
                "category": l.category,
                "message": l.message,
                "created_at": l.created_at.isoformat() if l.created_at else None,
            }
            for l in sys_logs
        ],
        "audit_logs": [
            {
                "id": a.id,
                "actor": a.actor_username,
                "action": a.action,
                "target": a.target_resource,
                "outcome": a.outcome,
                "created_at": a.created_at.isoformat() if a.created_at else None,
            }
            for a in audit_logs
        ],
    }
