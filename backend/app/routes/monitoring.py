"""Real-time network monitoring start/stop/status and interface discovery routes."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile, status
from sqlalchemy import desc
from sqlalchemy.orm import Session

from ai_engine.preprocessing.adapters import generate_synthetic_sample_dataset
from backend.app.config import get_settings
from backend.app.database import models, repositories, schemas
from backend.app.database.connection import SessionLocal, get_db
from backend.app.dependencies import require_any_authenticated, require_security_admin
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
    return {
        "interfaces": monitor_controller.list_interfaces(),
        "environment": monitor_controller.environment_status(),
    }


@router.get("/status")
def get_monitoring_status(_user: models.User = Depends(require_any_authenticated)) -> Dict[str, Any]:
    return monitor_controller.get_status()


@router.post("/start")
async def start_monitoring(
    payload: schemas.MonitoringStartRequest,
    admin: models.User = Depends(require_security_admin),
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
            bpf_filter=payload.bpf_filter,
            max_queue_size=payload.max_queue_size,
            active_timeout_sec=payload.active_timeout_sec,
            idle_timeout_sec=payload.idle_timeout_sec,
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
    await publish_monitoring_event("monitoring_started", state)
    return state


@router.post("/switch-interface")
async def switch_interface(
    payload: schemas.MonitoringSwitchRequest,
    admin: models.User = Depends(require_security_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    session_rec = models.MonitoringSession(
        interface_name=payload.interface,
        mode="LIVE",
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
                    is_synthetic_sample=False,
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
                    "is_synthetic_sample": False,
                    "error": str(exc),
                }
            await publish_monitoring_event("flow_detected", {"flow": result, "counters": monitor_controller.get_status()})
        finally:
            db_bg.close()

    try:
        state = await monitor_controller.switch_interface(
            interface=payload.interface,
            on_flow_async=_on_flow,
            bpf_filter=payload.bpf_filter,
            session_id=session_id,
        )
    except (PermissionError, ValueError, RuntimeError) as exc:
        session_rec.status = "ERROR"
        session_rec.error_message = str(exc)
        session_rec.stopped_at = datetime.now(timezone.utc)
        db.commit()
        code = status.HTTP_403_FORBIDDEN if isinstance(exc, PermissionError) else status.HTTP_400_BAD_REQUEST
        raise HTTPException(status_code=code, detail=str(exc)) from exc

    repositories.log_system_event(
        db, "INFO", "MONITORING", f"Switched capture interface to {payload.interface}", actor_user_id=admin.id
    )
    await publish_monitoring_event("monitoring_switched", state)
    return state


@router.post("/replay-pcap")
async def replay_pcap(
    file: UploadFile = File(...),
    speed_multiplier: float = Query(default=1.0, ge=0.0, le=100.0),
    admin: models.User = Depends(require_security_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    filename = Path(file.filename or "").name
    if not filename.lower().endswith((".pcap", ".pcapng")):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Only .pcap or .pcapng files are supported.",
        )
    if monitor_controller.status in {"RUNNING", "PAUSED"}:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Monitoring is already running.")

    raw_bytes = await file.read()
    if len(raw_bytes) < 24:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="PCAP file is too small or corrupt.")
    magic = raw_bytes[:4]
    valid_magics = {
        b"\xd4\xc3\xb2\xa1",
        b"\xa1\xb2\xc3\xd4",
        b"\x4d\x3c\xb2\xa1",
        b"\xa1\xb2\x3c\x4d",
        b"\x0a\x0d\x0d\x0a",  # PCAPNG Section Header Block
    }
    if magic not in valid_magics:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid PCAP/PCAPNG magic header.")

    settings = get_settings()
    pcap_dir = Path(settings.DATASET_SAMPLES_DIR) / "pcap_replays"
    pcap_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    dest_path = pcap_dir / f"{ts}_{filename}"
    dest_path.write_bytes(raw_bytes)

    session_rec = models.MonitoringSession(
        interface_name=f"PCAP:{filename}",
        mode="PCAP_REPLAY",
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
                    is_synthetic_sample=False,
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
                    "is_synthetic_sample": False,
                    "error": str(exc),
                }
            result["data_source"] = "PCAP_REPLAY"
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
        state = await monitor_controller.start_pcap_replay(
            pcap_path=dest_path,
            on_flow_async=_on_flow,
            speed_multiplier=speed_multiplier,
            session_id=session_id,
        )
    except (ValueError, RuntimeError) as exc:
        session_rec.status = "ERROR"
        session_rec.error_message = str(exc)
        session_rec.stopped_at = datetime.now(timezone.utc)
        db.commit()
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    repositories.log_system_event(
        db, "INFO", "MONITORING", f"Started PCAP replay: {filename} (speed={speed_multiplier}x)", actor_user_id=admin.id
    )
    await publish_monitoring_event("pcap_replay_started", state)
    return state


@router.get("/active-flows")
def list_active_flows(
    limit: int = Query(default=50, ge=1, le=200),
    _user: models.User = Depends(require_any_authenticated),
) -> Dict[str, Any]:
    return {"items": monitor_controller.active_flows_snapshot(limit=limit)}


@router.post("/stop")
async def stop_monitoring(
    admin: models.User = Depends(require_security_admin),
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
    admin: models.User = Depends(require_security_admin),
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
    admin: models.User = Depends(require_security_admin),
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
