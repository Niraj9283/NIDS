"""Behavioural window analysis and concept drift monitoring routes."""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import desc
from sqlalchemy.orm import Session

from backend.app.database import models, repositories
from backend.app.database.connection import get_db
from backend.app.dependencies import require_analyst_or_admin, require_any_authenticated
from backend.app.services.detection_service import behaviour_analyzer

router = APIRouter(prefix="/api/behaviour", tags=["Behaviour & Drift"])


@router.get("/overview")
def behaviour_overview(
    window: str = Query(default="1m", pattern=r"^(10s|30s|1m|5m|1h|24h)$"),
    _user: models.User = Depends(require_any_authenticated),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    windows = {
        k: behaviour_analyzer.window_overview(k)
        for k in ("10s", "30s", "1m", "5m", "1h", "24h")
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


@router.post("/baselines/{host_ip}/freeze")
def freeze_host_baseline(
    host_ip: str,
    user: models.User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    res = behaviour_analyzer.freeze_baseline(host_ip)
    repositories.log_audit_event(
        db, "BASELINE_FREEZE", host_ip, "SUCCESS", actor_user_id=user.id, actor_username=user.username
    )
    return res


@router.post("/baselines/{host_ip}/approve")
def approve_host_baseline(
    host_ip: str,
    user: models.User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    res = behaviour_analyzer.approve_baseline(host_ip)
    repositories.log_audit_event(
        db, "BASELINE_APPROVE", host_ip, "SUCCESS", actor_user_id=user.id, actor_username=user.username
    )
    return res


@router.post("/baselines/{host_ip}/rollback")
def rollback_host_baseline(
    host_ip: str,
    user: models.User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    try:
        res = behaviour_analyzer.rollback_baseline(host_ip)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    repositories.log_audit_event(
        db, "BASELINE_ROLLBACK", host_ip, "SUCCESS", actor_user_id=user.id, actor_username=user.username
    )
    return res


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


@router.post("/baselines/{host_ip}/freeze")
def freeze_host_baseline(
    host_ip: str,
    user: models.User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    res = behaviour_analyzer.freeze_baseline(host_ip)
    repositories.log_audit_event(
        db, "BASELINE_FREEZE", host_ip, "SUCCESS", actor_user_id=user.id, actor_username=user.username
    )
    return res


@router.post("/baselines/{host_ip}/approve")
def approve_host_baseline(
    host_ip: str,
    user: models.User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    res = behaviour_analyzer.approve_baseline(host_ip)
    repositories.log_audit_event(
        db, "BASELINE_APPROVE", host_ip, "SUCCESS", actor_user_id=user.id, actor_username=user.username
    )
    return res


@router.post("/baselines/{host_ip}/rollback")
def rollback_host_baseline(
    host_ip: str,
    user: models.User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    try:
        res = behaviour_analyzer.rollback_baseline(host_ip)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    repositories.log_audit_event(
        db, "BASELINE_ROLLBACK", host_ip, "SUCCESS", actor_user_id=user.id, actor_username=user.username
    )
    return res
