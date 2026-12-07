"""System health, hardware metrics (CPU, RAM, GPU), queue health, and audit/system logs."""

from __future__ import annotations

from typing import Any, Dict

import psutil
from fastapi import APIRouter, Depends
from sqlalchemy import desc, text
from sqlalchemy.orm import Session

from backend.app.database import models
from backend.app.database.connection import get_db
from backend.app.dependencies import require_any_authenticated
from backend.app.routes.monitoring import monitor_controller
from backend.app.services.model_manager import model_manager
from backend.app.websocket.manager import ws_manager

router = APIRouter(prefix="/api/system", tags=["System Health"])


@router.get("/health")
def system_health(
    _user: models.User = Depends(require_any_authenticated),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    db_ok = True
    try:
        db.execute(text("SELECT 1"))
    except Exception:
        db_ok = False

    mon = monitor_controller.get_status()
    avail = model_manager.availability()
    return {
        "backend_status": "HEALTHY",
        "database_status": "CONNECTED" if db_ok else "ERROR",
        "websocket_connections": {
            "total": ws_manager.active_count(),
            "monitoring": ws_manager.active_count("monitoring"),
            "alerts": ws_manager.active_count("alerts"),
            "dashboard": ws_manager.active_count("dashboard"),
        },
        "capture_worker": mon.get("capture_health", {}),
        "models_loaded": avail,
    }


@router.get("/metrics")
def system_metrics(_user: models.User = Depends(require_any_authenticated)) -> Dict[str, Any]:
    mem = psutil.virtual_memory()
    cpu_pct = psutil.cpu_percent(interval=0.1)
    gpu_info: Dict[str, Any] = {"cuda_available": False, "device_name": None}
    try:
        import torch

        gpu_info["cuda_available"] = bool(torch.cuda.is_available())
        if gpu_info["cuda_available"]:
            gpu_info["device_name"] = torch.cuda.get_device_name(0)
    except Exception:
        pass

    mon = monitor_controller.get_status()
    return {
        "cpu_percent": cpu_pct,
        "cpu_cores": psutil.cpu_count(logical=True),
        "memory_total_mb": round(mem.total / (1024 * 1024), 1),
        "memory_used_mb": round(mem.used / (1024 * 1024), 1),
        "memory_percent": mem.percent,
        "gpu": gpu_info,
        "capture_health": mon.get("capture_health", {}),
    }


@router.get("/logs")
def system_logs(
    _user: models.User = Depends(require_any_authenticated),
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
