"""Monitoring statistics and captured flow query helpers."""

from __future__ import annotations

from typing import Any, Dict

from sqlalchemy import desc, func
from sqlalchemy.orm import Session

from backend.app.database import models
from network_monitor.live_monitor import LiveMonitorController


def get_monitoring_statistics(db: Session, controller: LiveMonitorController) -> Dict[str, Any]:
    status_data = controller.get_status()
    total_db_flows = db.query(models.NetworkFlow).count()
    proto_rows = (
        db.query(models.NetworkFlow.protocol, func.count(models.NetworkFlow.id))
        .group_by(models.NetworkFlow.protocol)
        .all()
    )
    sessions = (
        db.query(models.MonitoringSession)
        .order_by(desc(models.MonitoringSession.started_at))
        .limit(10)
        .all()
    )
    return {
        "live_status": status_data,
        "persisted_flows_count": total_db_flows,
        "persisted_protocol_distribution": {r[0]: int(r[1]) for r in proto_rows},
        "recent_sessions": [
            {
                "id": s.id,
                "interface_name": s.interface_name,
                "mode": s.mode,
                "status": s.status,
                "packets_captured": s.packets_captured,
                "flows_processed": s.flows_processed,
                "error_message": s.error_message,
                "started_at": s.started_at.isoformat() if s.started_at else None,
                "stopped_at": s.stopped_at.isoformat() if s.stopped_at else None,
            }
            for s in sessions
        ],
    }
