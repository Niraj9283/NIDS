"""Real-time network monitoring start/stop/status and interface discovery routes."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import desc
from sqlalchemy.orm import Session

from ai_engine.preprocessing.adapters import generate_synthetic_sample_dataset
from backend.app.config import get_settings
from backend.app.database import models, repositories, schemas
from backend.app.database.connection import SessionLocal, get_db
from backend.app.dependencies import require_admin, require_any_authenticated
from backend.app.services.detection_service import ModelUnavailableError, detection_service
from backend.app.services.monitoring_service import get_monitoring_statistics
from backend.app.websocket.events import (
    publish_alert_event,
    publish_dashboard_event,
    publish_monitoring_event,
)
from network_monitor.live_monitor import LiveMonitorController

router = APIRouter(prefix="/api/monitoring", tags=["Monitoring"])
monitor_controller = LiveMonitorController()


@router.get("/interfaces")
def list_interfaces(_user: models.User = Depends(require_any_authenticated)) -> Dict[str, Any]:
    return {"interfaces": monitor_controller.list_interfaces()}


@router.get("/status")
def get_monitoring_status(_user: models.User = Depends(require_any_authenticated)) -> Dict[str, Any]:
    return monitor_controller.get_status()


@router.post("/start")
async def start_monitoring(
    payload: schemas.MonitoringStartRequest,
    admin: models.User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    settings = get_settings()
    if payload.use_sample_mode and not settings.ALLOW_SAMPLE_MODE:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Sample replay mode is disabled in configuration.",
        )
    if monitor_controller.status == "RUNNING":
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Monitoring is already running.")

    sample_csv = Path(settings.DATASET_SAMPLES_DIR) / "synthetic_sample_flows.csv"
    if payload.use_sample_mode and not sample_csv.exists():
        sample_csv = generate_synthetic_sample_dataset(Path(settings.MODEL_DIR).parent)

    session_rec = models.MonitoringSession(
        interface_name=payload.interface or ("SAMPLE_DATASET_REPLAY" if payload.use_sample_mode else ""),
        mode="SAMPLE_REPLAY" if payload.use_sample_mode else "LIVE",
        status="RUNNING",
        started_by_id=admin.id,
    )
    db.add(session_rec)
    db.commit()
    db.refresh(session_rec)
    session_id = session_rec.id

    async def _on_flow(flow: Dict[str, Any]) -> None:
        db_bg = SessionLocal()
        try:
            try:
                result = detection_service.predict_and_persist(
                    db=db_bg,
                    source_ip=str(flow["source_ip"]),
                    destination_ip=str(flow["destination_ip"]),
                    source_port=int(flow.get("source_port", 0)),
                    destination_port=int(flow.get("destination_port", 0)),
                    protocol=str(flow.get("protocol", "TCP")),
                    features=flow["features"],
                    session_id=session_id,
                    packet_count=int(flow.get("packet_count", 1)),
                    total_bytes=int(flow.get("total_bytes", 0)),
                    duration_us=float(flow.get("duration_us", 0.0)),
                    is_synthetic_sample=bool(flow.get("is_synthetic_sample", False)),
                )
            except ModelUnavailableError as exc:
                result = {
                    "source_ip": flow["source_ip"],
                    "destination_ip": flow["destination_ip"],
                    "protocol": flow.get("protocol", "TCP"),
                    "prediction": "ModelUnavailable",
                    "attack_category": "Unclassified",
                    "risk_score": 0,
                    "severity": "INFORMATIONAL",
                    "is_synthetic_sample": bool(flow.get("is_synthetic_sample", False)),
                    "error": str(exc),
                }

            sess = db_bg.query(models.MonitoringSession).filter(models.MonitoringSession.id == session_id).first()
            if sess is not None:
                sess.packets_captured = monitor_controller.analyser.total_packets
                sess.flows_processed = monitor_controller.analyser.flows_completed
                db_bg.commit()

            await publish_monitoring_event(
                "flow_detected",
                {"flow": result, "counters": monitor_controller.get_status()},
            )
            if result.get("alert"):
                await publish_alert_event(result["alert"])
            await publish_dashboard_event({"latest_flow": result})
        finally:
            db_bg.close()

    try:
        state = await monitor_controller.start(
            interface=payload.interface,
            on_flow_async=_on_flow,
            use_sample_mode=payload.use_sample_mode,
            sample_csv_path=sample_csv,
            session_id=session_id,
        )
    except (PermissionError, ValueError, FileNotFoundError, RuntimeError) as exc:
        session_rec.status = "ERROR"
        session_rec.error_message = str(exc)
        session_rec.stopped_at = datetime.now(timezone.utc)
        db.commit()
        code = status.HTTP_403_FORBIDDEN if isinstance(exc, PermissionError) else status.HTTP_400_BAD_REQUEST
        raise HTTPException(status_code=code, detail=str(exc)) from exc

    repositories.log_system_event(
        db,
        "INFO",
        "MONITORING",
        f"Monitoring started ({state['mode']}) on {state['interface']}",
        actor_user_id=admin.id,
    )
    return state


@router.post("/stop")
async def stop_monitoring(
    admin: models.User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    state = await monitor_controller.stop()
    if monitor_controller.session_id:
        sess = (
            db.query(models.MonitoringSession)
            .filter(models.MonitoringSession.id == monitor_controller.session_id)
            .first()
        )
        if sess is not None:
            sess.status = "STOPPED"
            sess.stopped_at = datetime.now(timezone.utc)
            sess.packets_captured = state.get("total_packets", 0)
            sess.flows_processed = state.get("flows_completed", 0)
            db.commit()

    repositories.log_system_event(
        db, "INFO", "MONITORING", "Monitoring stopped", actor_user_id=admin.id
    )
    await publish_monitoring_event("monitoring_stopped", state)
    return state


@router.post("/pause")
async def pause_monitoring(
    admin: models.User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    try:
        state = monitor_controller.pause()
    except RuntimeError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    repositories.log_system_event(db, "INFO", "MONITORING", "Monitoring paused", actor_user_id=admin.id)
    await publish_monitoring_event("monitoring_paused", state)
    return state


@router.post("/resume")
async def resume_monitoring(
    admin: models.User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    try:
        state = monitor_controller.resume()
    except RuntimeError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    repositories.log_system_event(db, "INFO", "MONITORING", "Monitoring resumed", actor_user_id=admin.id)
    await publish_monitoring_event("monitoring_resumed", state)
    return state


@router.get("/flows")
def list_recent_flows(
    limit: int = Query(default=50, ge=1, le=200),
    _user: models.User = Depends(require_any_authenticated),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    rows = db.query(models.NetworkFlow).order_by(desc(models.NetworkFlow.captured_at)).limit(limit).all()
    return {
        "items": [
            {
                "id": f.id,
                "session_id": f.session_id,
                "source_ip": f.source_ip,
                "destination_ip": f.destination_ip,
                "source_port": f.source_port,
                "destination_port": f.destination_port,
                "protocol": f.protocol,
                "packet_count": f.packet_count,
                "total_bytes": f.total_bytes,
                "duration_us": f.duration_us,
                "is_synthetic_sample": f.is_synthetic_sample,
                "captured_at": f.captured_at.isoformat() if f.captured_at else None,
            }
            for f in rows
        ]
    }


@router.get("/statistics")
def monitoring_statistics(
    _user: models.User = Depends(require_any_authenticated),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    return get_monitoring_statistics(db, monitor_controller)
