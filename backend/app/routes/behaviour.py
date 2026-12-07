"""Behavioural window analysis and concept drift monitoring routes."""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter, Depends, Query
from sqlalchemy import desc
from sqlalchemy.orm import Session

from backend.app.database import models
from backend.app.database.connection import get_db
from backend.app.dependencies import require_any_authenticated
from backend.app.services.detection_service import behaviour_analyzer

router = APIRouter(prefix="/api/behaviour", tags=["Behaviour & Drift"])


@router.get("/overview")
def behaviour_overview(
    window: str = Query(default="1m", pattern=r"^(10s|30s|1m|5m)$"),
    _user: models.User = Depends(require_any_authenticated),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    windows = {
        k: behaviour_analyzer.window_overview(k)
        for k in ("10s", "30s", "1m", "5m")
    }
    drift_events = (
        db.query(models.DriftEvent)
        .order_by(desc(models.DriftEvent.detected_at))
        .limit(20)
        .all()
    )
    return {
        "selected_window": windows[window],
        "all_windows": windows,
        "recent_drift_warnings": [
            {
                "id": d.id,
                "metric_name": d.metric_name,
                "baseline_mean": d.baseline_mean,
                "recent_mean": d.recent_mean,
                "z_score": d.z_score,
                "sample_count": d.sample_count,
                "message": d.message,
                "detected_at": d.detected_at.isoformat() if d.detected_at else None,
            }
            for d in drift_events
        ],
    }


@router.get("/hosts")
def behaviour_hosts(
    _user: models.User = Depends(require_any_authenticated),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    live_hosts = behaviour_analyzer.all_host_profiles(window_key="5m")
    db_baselines = (
        db.query(models.BehaviourBaseline)
        .order_by(desc(models.BehaviourBaseline.updated_at))
        .limit(50)
        .all()
    )
    return {
        "live_window_hosts": live_hosts,
        "persisted_baselines": [
            {
                "host_ip": b.host_ip,
                "avg_packet_rate": b.avg_packet_rate,
                "avg_byte_rate": b.avg_byte_rate,
                "unique_ports_seen": b.unique_ports_seen,
                "flow_count": b.flow_count,
                "deviation_flags": b.deviation_flags_json,
                "updated_at": b.updated_at.isoformat() if b.updated_at else None,
            }
            for b in db_baselines
        ],
    }


@router.get("/anomalies")
def behaviour_anomalies(
    _user: models.User = Depends(require_any_authenticated),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    hosts = [h for h in behaviour_analyzer.all_host_profiles(window_key="5m") if h.get("deviation_flags")]
    drift_events = (
        db.query(models.DriftEvent)
        .order_by(desc(models.DriftEvent.detected_at))
        .limit(30)
        .all()
    )
    return {
        "deviating_hosts": hosts,
        "drift_warnings": [
            {
                "id": d.id,
                "metric_name": d.metric_name,
                "baseline_mean": d.baseline_mean,
                "recent_mean": d.recent_mean,
                "z_score": d.z_score,
                "message": d.message,
                "detected_at": d.detected_at.isoformat() if d.detected_at else None,
            }
            for d in drift_events
        ],
    }
