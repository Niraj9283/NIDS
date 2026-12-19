"""SOC Dashboard overview, time-series traffic, and threat distribution endpoints."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy import desc, func
from sqlalchemy.orm import Session

from backend.app.database import models
from backend.app.database.connection import get_db
from backend.app.dependencies import require_any_authenticated
from backend.app.routes.monitoring import monitor_controller
from backend.app.services.alert_service import alert_to_dict
from backend.app.services.model_manager import model_manager

router = APIRouter(prefix="/api/dashboard", tags=["Dashboard"])


@router.get("/overview")
def dashboard_overview(
    _user: models.User = Depends(require_any_authenticated),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    total_flows = db.query(models.NetworkFlow).count()
    total_packets_db = db.query(func.coalesce(func.sum(models.NetworkFlow.packet_count), 0)).scalar() or 0
    detected_intrusions = (
        db.query(models.IntrusionLog).filter(models.IntrusionLog.prediction == "Malicious").count()
    )
    suspicious_connections = (
        db.query(models.IntrusionLog).filter(models.IntrusionLog.prediction == "Suspicious").count()
    )
    critical_alerts = (
        db.query(models.Alert)
        .filter(models.Alert.severity == "CRITICAL", models.Alert.status != "RESOLVED")
        .count()
    )
    high_alerts = (
        db.query(models.Alert)
        .filter(models.Alert.severity == "HIGH", models.Alert.status != "RESOLVED")
        .count()
    )
    total_alerts = db.query(models.Alert).count()
    open_alerts = db.query(models.Alert).filter(models.Alert.status.in_(["OPEN", "NEW", "INVESTIGATING"])).count()
    unknown_threats = (
        db.query(models.IntrusionLog)
        .filter(models.IntrusionLog.detection_category == "SUSPICIOUS_UNKNOWN")
        .count()
    )
    active_incidents = (
        db.query(models.Incident)
        .filter(models.Incident.status != "CLOSED")
        .count()
    )
    blocked_ips_active = db.query(models.BlockedIP).filter(models.BlockedIP.block_status == "ACTIVE").count()

    mon_status = monitor_controller.get_status()

    return {
        "total_network_flows": total_flows,
        "total_packets_captured": max(int(total_packets_db), int(mon_status.get("total_packets", 0))),
        "detected_intrusions": detected_intrusions,
        "suspicious_connections": suspicious_connections,
        "unknown_threats": unknown_threats,
        "critical_alerts": critical_alerts,
        "high_alerts": high_alerts,
        "total_alerts": total_alerts,
        "open_alerts": open_alerts,
        "active_incidents": active_incidents,
        "active_blocked_ips": blocked_ips_active,
        "monitoring_status": mon_status["status"],
        "monitoring_mode": mon_status["mode"],
        "is_synthetic_sample_active": mon_status["is_synthetic_sample"],
        "active_interface": mon_status["interface"],
        "capture_health": mon_status.get("capture_health", {}),
        "models_loaded": model_manager.availability(),
    }


@router.get("/recent-alerts")
def dashboard_recent_alerts(
    limit: int = Query(default=10, ge=1, le=50),
    _user: models.User = Depends(require_any_authenticated),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    rows = db.query(models.Alert).order_by(desc(models.Alert.created_at)).limit(limit).all()
    return {"items": [alert_to_dict(a) for a in rows]}


@router.get("/traffic")
def dashboard_traffic(
    hours: int = Query(default=24, ge=1, le=168),
    minutes: Optional[int] = Query(default=None, ge=1, le=10080),
    _user: models.User = Depends(require_any_authenticated),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    effective_minutes = minutes if minutes is not None else hours * 60
    cutoff = datetime.now(timezone.utc) - timedelta(minutes=effective_minutes)
    bucket_fmt = "%Y-%m-%d %H:%M" if effective_minutes <= 120 else "%Y-%m-%d %H:00"
    logs = (
        db.query(models.IntrusionLog)
        .filter(models.IntrusionLog.detected_at >= cutoff)
        .order_by(models.IntrusionLog.detected_at.asc())
        .all()
    )
    buckets: Dict[str, Dict[str, Any]] = defaultdict(
        lambda: {"timestamp": "", "total": 0, "benign": 0, "suspicious": 0, "malicious": 0}
    )
    for row in logs:
        ts_key = row.detected_at.strftime(bucket_fmt) if row.detected_at else "unknown"
        b = buckets[ts_key]
        b["timestamp"] = ts_key
        b["total"] += 1
        if row.prediction == "Malicious":
            b["malicious"] += 1
        elif row.prediction == "Suspicious":
            b["suspicious"] += 1
        else:
            b["benign"] += 1

    series = [buckets[k] for k in sorted(buckets.keys())]
    return {"hours": hours, "minutes": effective_minutes, "series": series}


@router.get("/threat-distribution")
def dashboard_threat_distribution(
    _user: models.User = Depends(require_any_authenticated),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    attack_rows = (
        db.query(models.IntrusionLog.attack_category, func.count(models.IntrusionLog.id))
        .filter(models.IntrusionLog.prediction != "Benign")
        .group_by(models.IntrusionLog.attack_category)
        .order_by(desc(func.count(models.IntrusionLog.id)))
        .all()
    )
    severity_rows = (
        db.query(models.IntrusionLog.severity, func.count(models.IntrusionLog.id))
        .group_by(models.IntrusionLog.severity)
        .all()
    )
    protocol_rows = (
        db.query(models.NetworkFlow.protocol, func.count(models.NetworkFlow.id))
        .group_by(models.NetworkFlow.protocol)
        .all()
    )
    top_ip_rows = (
        db.query(
            models.IntrusionLog.source_ip,
            func.count(models.IntrusionLog.id).label("events"),
            func.max(models.IntrusionLog.risk_score).label("max_risk"),
        )
        .filter(models.IntrusionLog.prediction != "Benign")
        .group_by(models.IntrusionLog.source_ip)
        .order_by(desc("events"))
        .limit(10)
        .all()
    )

    return {
        "attack_distribution": [{"name": r[0], "value": int(r[1])} for r in attack_rows],
        "severity_distribution": [{"name": r[0], "value": int(r[1])} for r in severity_rows],
        "protocol_distribution": [{"name": r[0], "value": int(r[1])} for r in protocol_rows],
        "top_suspicious_ips": [
            {"source_ip": r[0], "events": int(r[1]), "max_risk": int(r[2] or 0)} for r in top_ip_rows
        ],
    }
