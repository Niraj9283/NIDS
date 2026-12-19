"""Intrusion Prevention System (IPS) modes, recommendations, approval workflow, safeguards, and history routes."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import desc
from sqlalchemy.orm import Session

from backend.app.config import get_settings
from backend.app.database import models, repositories, schemas
from backend.app.database.connection import get_db
from backend.app.dependencies import (
    require_analyst_or_admin,
    require_any_authenticated,
    require_security_admin,
)
from prevention.firewall_manager import create_firewall_adapter, validate_blockable_ip
from prevention.ip_blocker import DuplicateBlockError, IPBlockerService, IPSMode

router = APIRouter(prefix="/api/prevention", tags=["Prevention"])

_settings = get_settings()
ip_blocker_service = IPBlockerService(
    adapter=create_firewall_adapter(_settings.FIREWALL_ADAPTER),
    mode=IPSMode(_settings.IPS_MODE),
    protected_ips=_settings.protected_ips_set,
)


def _expire_stale_blocks(db: Session) -> int:
    """Automatically unblock and mark expired any ACTIVE BlockedIP past expires_at."""
    now = datetime.now(timezone.utc)
    active_rows = (
        db.query(models.BlockedIP)
        .filter(models.BlockedIP.block_status == "ACTIVE")
        .all()
    )
    expired_count = 0
    for row in active_rows:
        exp = row.expires_at
        if exp is None:
            continue
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        if exp <= now:
            try:
                ip_blocker_service.unblock_ip(row.ip_address, confirmed=True)
            except Exception:
                pass
            row.block_status = "EXPIRED"
            row.unblocked_at = now
            db.add(
                models.PreventionHistoryRecord(
                    ip_address=row.ip_address,
                    action="EXPIRE",
                    reason="Automatic block expiration",
                    adapter=row.firewall_adapter,
                    ips_mode=row.ips_mode,
                    simulated=row.firewall_adapter == "simulated",
                    outcome="SUCCESS",
                    verified=True,
                )
            )
            repositories.log_audit_event(
                db,
                action="IPS_EXPIRE_BLOCK",
                target_resource=row.ip_address,
                outcome="SUCCESS",
                actor_username="system",
                details={"block_id": row.id},
            )
            expired_count += 1
    if expired_count:
        db.commit()
    return expired_count


def _serialize_request(r: models.PreventionRequest) -> Dict[str, Any]:
    return {
        "id": r.id,
        "target_ip": r.target_ip,
        "incident_id": r.incident_id,
        "detection_evidence": r.detection_evidence_json or {},
        "threat_severity": r.threat_severity,
        "model_confidence": r.model_confidence,
        "proposed_action": r.proposed_action,
        "reason": r.reason,
        "duration_minutes": r.duration_minutes,
        "expires_at": r.expires_at.isoformat() if r.expires_at else None,
        "status": r.status,
        "requested_by_username": r.requested_by_username,
        "approved_by_username": r.approved_by_username,
        "rejected_reason": r.rejected_reason,
        "execution_result": r.execution_result_json or {},
        "verified": r.verified,
        "created_at": r.created_at.isoformat() if r.created_at else None,
        "updated_at": r.updated_at.isoformat() if r.updated_at else None,
        "executed_at": r.executed_at.isoformat() if r.executed_at else None,
    }


def _active_ip_set(db: Session) -> set[str]:
    rows = db.query(models.BlockedIP.ip_address).filter(models.BlockedIP.block_status == "ACTIVE").all()
    return {r[0] for r in rows}


@router.get("/status")
def get_prevention_status(
    _user: models.User = Depends(require_any_authenticated),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    _expire_stale_blocks(db)
    active_count = db.query(models.BlockedIP).filter(models.BlockedIP.block_status == "ACTIVE").count()
    pending_count = (
        db.query(models.PreventionRequest)
        .filter(models.PreventionRequest.status == "PENDING_APPROVAL")
        .count()
    )
    avail, avail_msg = ip_blocker_service.adapter.is_available()
    return {
        "ips_mode": ip_blocker_service.mode.value,
        "firewall_adapter": ip_blocker_service.adapter.adapter_name,
        "adapter_available": avail,
        "adapter_message": avail_msg,
        "is_simulated": ip_blocker_service.adapter.adapter_name == "simulated"
        or ip_blocker_service.mode == IPSMode.SIMULATION,
        "emergency_disabled": ip_blocker_service.emergency_disabled,
        "emergency_reason": ip_blocker_service.emergency_reason,
        "max_concurrent_blocks": ip_blocker_service.max_concurrent_blocks,
        "protected_ips": sorted(ip_blocker_service.protected_ips),
        "critical_ips": sorted(ip_blocker_service.critical_ips),
        "active_blocks": active_count,
        "pending_approvals": pending_count,
    }


@router.post("/mode")
def set_prevention_mode(
    payload: schemas.PreventionModeRequest,
    admin: models.User = Depends(require_security_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    prev = ip_blocker_service.mode.value
    ip_blocker_service.mode = IPSMode(payload.ips_mode)
    repositories.log_audit_event(
        db,
        action="IPS_MODE_CHANGE",
        target_resource="prevention_mode",
        actor_user_id=admin.id,
        actor_username=admin.username,
        details={"previous": prev, "new": ip_blocker_service.mode.value},
    )
    return {"ips_mode": ip_blocker_service.mode.value}


@router.post("/emergency-disable")
def toggle_emergency_kill_switch(
    payload: schemas.EmergencyToggleRequest,
    admin: models.User = Depends(require_security_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    ip_blocker_service.set_emergency_disabled(payload.disabled, reason=payload.reason)
    rolled_back = 0
    if payload.disabled and payload.rollback_active_blocks:
        now = datetime.now(timezone.utc)
        active = db.query(models.BlockedIP).filter(models.BlockedIP.block_status == "ACTIVE").all()
        for row in active:
            try:
                ip_blocker_service.unblock_ip(row.ip_address, confirmed=True)
            except Exception:
                pass
            row.block_status = "ROLLED_BACK"
            row.unblocked_by_id = admin.id
            row.unblocked_at = now
            db.add(
                models.PreventionHistoryRecord(
                    ip_address=row.ip_address,
                    action="ROLLBACK",
                    reason=f"Emergency kill switch: {payload.reason}",
                    adapter=row.firewall_adapter,
                    ips_mode=ip_blocker_service.mode.value,
                    simulated=row.firewall_adapter == "simulated",
                    outcome="ROLLED_BACK",
                    verified=True,
                    actor_user_id=admin.id,
                )
            )
            rolled_back += 1
        db.commit()

    repositories.log_audit_event(
        db,
        action="IPS_EMERGENCY_KILL_SWITCH",
        target_resource="prevention_kill_switch",
        actor_user_id=admin.id,
        actor_username=admin.username,
        details={
            "emergency_disabled": ip_blocker_service.emergency_disabled,
            "reason": payload.reason,
            "rolled_back_blocks": rolled_back,
        },
    )
    return {
        "emergency_disabled": ip_blocker_service.emergency_disabled,
        "emergency_reason": ip_blocker_service.emergency_reason,
        "rolled_back_blocks": rolled_back,
    }


@router.post("/allowlist")
def update_allowlist(
    payload: schemas.AllowlistUpdateRequest,
    admin: models.User = Depends(require_security_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    ip_str = payload.ip_address.strip()
    if payload.action == "REMOVE":
        if ip_str in {"127.0.0.1", "::1"}:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Loopback addresses cannot be removed from the protected allowlist.",
            )
        ip_blocker_service.protected_ips.discard(ip_str)
    else:
        ip_blocker_service.protected_ips.add(ip_str)
    repositories.log_audit_event(
        db,
        action="IPS_ALLOWLIST_UPDATE",
        target_resource=ip_str,
        actor_user_id=admin.id,
        actor_username=admin.username,
        details={"action": payload.action},
    )
    return {"protected_ips": sorted(ip_blocker_service.protected_ips)}


@router.post("/expire")
def trigger_block_expiration(
    admin: models.User = Depends(require_security_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    count = _expire_stale_blocks(db)
    return {"expired_count": count}


@router.get("/blocklist")
def get_blocklist(
    _user: models.User = Depends(require_any_authenticated),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    _expire_stale_blocks(db)
    now = datetime.now(timezone.utc)
    expiring_cutoff = now + timedelta(minutes=15)
    active_rows = (
        db.query(models.BlockedIP)
        .filter(models.BlockedIP.block_status == "ACTIVE")
        .order_by(desc(models.BlockedIP.created_at))
        .all()
    )
    items = []
    for r in active_rows:
        exp = r.expires_at
        if exp is not None and exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        items.append(
            {
                "id": r.id,
                "ip_address": r.ip_address,
                "reason": r.reason,
                "block_status": r.block_status,
                "firewall_adapter": r.firewall_adapter,
                "ips_mode": r.ips_mode,
                "expires_at": r.expires_at.isoformat() if r.expires_at else None,
                "expiring_soon": bool(exp is not None and exp <= expiring_cutoff),
                "blocked_by_id": r.blocked_by_id,
                "created_at": r.created_at.isoformat() if r.created_at else None,
            }
        )
    return {
        "ips_mode": ip_blocker_service.mode.value,
        "firewall_adapter": ip_blocker_service.adapter.adapter_name,
        "emergency_disabled": ip_blocker_service.emergency_disabled,
        "protected_ips": sorted(ip_blocker_service.protected_ips),
        "items": items,
    }


@router.get("/requests")
def list_prevention_requests(
    status_filter: Optional[str] = Query(default=None, alias="status"),
    _user: models.User = Depends(require_any_authenticated),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    q = db.query(models.PreventionRequest)
    if status_filter:
        q = q.filter(models.PreventionRequest.status == status_filter.upper())
    rows = q.order_by(desc(models.PreventionRequest.created_at)).limit(200).all()
    return {"items": [_serialize_request(r) for r in rows]}


@router.post("/requests", status_code=status.HTTP_201_CREATED)
def create_prevention_request(
    payload: schemas.PreventionRequestCreate,
    user: models.User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    try:
        ip_obj = validate_blockable_ip(
            payload.target_ip,
            protected_ips=ip_blocker_service.protected_ips,
            allow_private=True,
            critical_ips=ip_blocker_service.critical_ips,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    ip_str = str(ip_obj)
    if ip_str in _active_ip_set(db):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"IP {ip_str} is already actively blocked.",
        )

    req = models.PreventionRequest(
        target_ip=ip_str,
        incident_id=payload.incident_id,
        detection_evidence_json=payload.detection_evidence,
        threat_severity=payload.threat_severity,
        model_confidence=payload.model_confidence,
        proposed_action=payload.proposed_action,
        reason=payload.reason,
        duration_minutes=payload.duration_minutes,
        expires_at=datetime.now(timezone.utc) + timedelta(minutes=payload.duration_minutes),
        status="PENDING_APPROVAL",
        requested_by_username=user.username,
    )
    db.add(req)
    db.commit()
    db.refresh(req)

    repositories.log_audit_event(
        db,
        action="IPS_CREATE_REQUEST",
        target_resource=f"prevention_request:{req.id}",
        actor_user_id=user.id,
        actor_username=user.username,
        details={"target_ip": ip_str, "severity": payload.threat_severity, "reason": payload.reason},
    )
    return _serialize_request(req)


@router.post("/requests/{request_id}/approve")
def approve_prevention_request(
    request_id: int,
    payload: schemas.PreventionApprovalRequest,
    admin: models.User = Depends(require_security_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    _expire_stale_blocks(db)
    req = db.query(models.PreventionRequest).filter(models.PreventionRequest.id == request_id).first()
    if req is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Prevention request not found.")
    if req.status != "PENDING_APPROVAL":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Prevention request is already in state {req.status}.",
        )

    try:
        res = ip_blocker_service.block_ip(
            ip=req.target_ip,
            reason=req.reason,
            confirmed=payload.confirmed,
            duration_minutes=req.duration_minutes,
            is_automatic=False,
            override_private=payload.override_private,
            active_ips=_active_ip_set(db),
        )
    except DuplicateBlockError as exc:
        req.status = "FAILED"
        req.execution_result_json = {"error": str(exc)}
        db.add(models.PreventionHistoryRecord(
            ip_address=req.target_ip, action="BLOCK", reason=req.reason,
            adapter=ip_blocker_service.adapter.adapter_name, ips_mode=ip_blocker_service.mode.value,
            simulated=False, outcome="FAILED", verified=False, actor_user_id=admin.id,
        ))
        db.commit()
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except PermissionError as exc:
        req.status = "FAILED"
        req.execution_result_json = {"error": str(exc)}
        db.add(models.PreventionHistoryRecord(
            ip_address=req.target_ip, action="BLOCK", reason=req.reason,
            adapter=ip_blocker_service.adapter.adapter_name, ips_mode=ip_blocker_service.mode.value,
            simulated=False, outcome="FAILED", verified=False, actor_user_id=admin.id,
        ))
        db.commit()
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except ValueError as exc:
        req.status = "FAILED"
        req.execution_result_json = {"error": str(exc)}
        db.commit()
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except RuntimeError as exc:
        req.status = "FAILED"
        req.execution_result_json = {"error": str(exc)}
        db.add(models.PreventionHistoryRecord(
            ip_address=req.target_ip, action="BLOCK", reason=req.reason,
            adapter=ip_blocker_service.adapter.adapter_name, ips_mode=ip_blocker_service.mode.value,
            simulated=False, outcome="FAILED", verified=False, actor_user_id=admin.id,
        ))
        db.commit()
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)) from exc

    now = datetime.now(timezone.utc)
    exp_dt = datetime.fromisoformat(res["expires_at"]) if res.get("expires_at") else None
    is_sim = bool(res.get("simulated", False))
    verified = bool(res.get("verified", False))

    req.approved_by_username = admin.username
    req.executed_at = now
    req.expires_at = exp_dt
    req.verified = verified
    req.execution_result_json = res
    req.status = "SIMULATED" if is_sim else ("VERIFIED" if verified else "EXECUTED")

    if not is_sim:
        db.add(
            models.BlockedIP(
                ip_address=req.target_ip,
                reason=req.reason,
                block_status="ACTIVE",
                firewall_adapter=str(res.get("adapter", ip_blocker_service.adapter.adapter_name)),
                ips_mode=ip_blocker_service.mode.value,
                expires_at=exp_dt,
                blocked_by_id=admin.id,
            )
        )

    db.add(
        models.PreventionHistoryRecord(
            ip_address=req.target_ip,
            action="SIMULATE" if is_sim else "BLOCK",
            reason=req.reason,
            adapter=str(res.get("adapter", ip_blocker_service.adapter.adapter_name)),
            ips_mode=ip_blocker_service.mode.value,
            simulated=is_sim,
            outcome="SIMULATED" if is_sim else "SUCCESS",
            verified=verified,
            actor_user_id=admin.id,
        )
    )
    db.commit()
    db.refresh(req)

    repositories.log_audit_event(
        db,
        action="IPS_APPROVE_REQUEST",
        target_resource=f"prevention_request:{req.id}",
        actor_user_id=admin.id,
        actor_username=admin.username,
        details={"target_ip": req.target_ip, "status": req.status, "verified": verified},
    )
    return _serialize_request(req)


@router.post("/requests/{request_id}/reject")
def reject_prevention_request(
    request_id: int,
    payload: schemas.PreventionRejectRequest,
    admin: models.User = Depends(require_security_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    req = db.query(models.PreventionRequest).filter(models.PreventionRequest.id == request_id).first()
    if req is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Prevention request not found.")
    if req.status != "PENDING_APPROVAL":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Prevention request is already in state {req.status}.",
        )
    req.status = "REJECTED"
    req.approved_by_username = admin.username
    req.rejected_reason = payload.reason
    db.commit()
    db.refresh(req)

    repositories.log_audit_event(
        db,
        action="IPS_REJECT_REQUEST",
        target_resource=f"prevention_request:{req.id}",
        actor_user_id=admin.id,
        actor_username=admin.username,
        details={"target_ip": req.target_ip, "reason": payload.reason},
    )
    return _serialize_request(req)


@router.post("/requests/{request_id}/rollback")
def rollback_prevention_request(
    request_id: int,
    admin: models.User = Depends(require_security_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    req = db.query(models.PreventionRequest).filter(models.PreventionRequest.id == request_id).first()
    if req is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Prevention request not found.")
    if req.status not in {"EXECUTED", "VERIFIED", "SIMULATED"}:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Cannot rollback request in state {req.status}.",
        )
    res = ip_blocker_service.unblock_ip(req.target_ip, confirmed=True)
    now = datetime.now(timezone.utc)
    active = (
        db.query(models.BlockedIP)
        .filter(models.BlockedIP.ip_address == req.target_ip, models.BlockedIP.block_status == "ACTIVE")
        .all()
    )
    for row in active:
        row.block_status = "ROLLED_BACK"
        row.unblocked_by_id = admin.id
        row.unblocked_at = now
    req.status = "ROLLED_BACK"
    req.execution_result_json = {**(req.execution_result_json or {}), "rollback": res}
    db.add(
        models.PreventionHistoryRecord(
            ip_address=req.target_ip,
            action="ROLLBACK",
            reason=f"Rollback of request #{req.id}",
            adapter=ip_blocker_service.adapter.adapter_name,
            ips_mode=ip_blocker_service.mode.value,
            simulated=bool(res.get("simulated", True)),
            outcome="ROLLED_BACK",
            verified=bool(res.get("verified_removed", False)),
            actor_user_id=admin.id,
        )
    )
    db.commit()
    db.refresh(req)

    repositories.log_audit_event(
        db,
        action="IPS_ROLLBACK_REQUEST",
        target_resource=f"prevention_request:{req.id}",
        actor_user_id=admin.id,
        actor_username=admin.username,
        details={"target_ip": req.target_ip, "verified_removed": res.get("verified_removed")},
    )
    return _serialize_request(req)


@router.post("/block")
def block_ip(
    payload: schemas.BlockIPRequest,
    admin: models.User = Depends(require_security_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    _expire_stale_blocks(db)
    try:
        res = ip_blocker_service.block_ip(
            ip=payload.ip_address,
            reason=payload.reason,
            confirmed=payload.confirmed,
            duration_minutes=payload.duration_minutes,
            is_automatic=False,
            override_private=payload.override_private,
            active_ips=_active_ip_set(db),
        )
    except DuplicateBlockError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except PermissionError as exc:
        db.add(
            models.PreventionHistoryRecord(
                ip_address=payload.ip_address,
                action="BLOCK",
                reason=f"{payload.reason} [DENIED: {exc}]"[:255],
                adapter=ip_blocker_service.adapter.adapter_name,
                ips_mode=ip_blocker_service.mode.value,
                simulated=False,
                outcome="FAILED",
                verified=False,
                actor_user_id=admin.id,
            )
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except RuntimeError as exc:
        db.add(
            models.PreventionHistoryRecord(
                ip_address=payload.ip_address,
                action="BLOCK",
                reason=f"{payload.reason} [ERROR: {exc}]"[:255],
                adapter=ip_blocker_service.adapter.adapter_name,
                ips_mode=ip_blocker_service.mode.value,
                simulated=False,
                outcome="FAILED",
                verified=False,
                actor_user_id=admin.id,
            )
        )
        db.commit()
        code = status.HTTP_409_CONFLICT if "Maximum concurrent" in str(exc) else status.HTTP_503_SERVICE_UNAVAILABLE
        raise HTTPException(status_code=code, detail=str(exc)) from exc

    exp_dt = datetime.fromisoformat(res["expires_at"]) if res.get("expires_at") else None
    is_sim = ip_blocker_service.mode == IPSMode.SIMULATION
    rec = models.BlockedIP(
        ip_address=str(res["ip"]),
        reason=payload.reason,
        block_status="SIMULATED" if is_sim else "ACTIVE",
        firewall_adapter=str(res.get("adapter", ip_blocker_service.adapter.adapter_name)),
        ips_mode=ip_blocker_service.mode.value,
        expires_at=exp_dt,
        blocked_by_id=admin.id,
    )
    db.add(rec)
    db.add(
        models.PreventionHistoryRecord(
            ip_address=rec.ip_address,
            action="SIMULATE" if is_sim else "BLOCK",
            reason=payload.reason,
            adapter=rec.firewall_adapter,
            ips_mode=rec.ips_mode,
            simulated=bool(res.get("simulated", True)),
            outcome="SIMULATED" if is_sim else "SUCCESS",
            verified=bool(res.get("verified", False)),
            actor_user_id=admin.id,
        )
    )
    db.commit()
    db.refresh(rec)

    repositories.log_system_event(
        db,
        "WARNING",
        "PREVENTION",
        f"Blocked IP {rec.ip_address} via {rec.firewall_adapter}: {rec.reason}",
        actor_user_id=admin.id,
    )
    repositories.log_audit_event(
        db,
        action="IPS_BLOCK_IP",
        target_resource=rec.ip_address,
        outcome="SUCCESS",
        actor_user_id=admin.id,
        actor_username=admin.username,
        details={"adapter": rec.firewall_adapter, "ips_mode": rec.ips_mode, "reason": rec.reason},
    )
    return {
        "id": rec.id,
        "ip_address": rec.ip_address,
        "block_status": rec.block_status,
        "expires_at": rec.expires_at.isoformat() if rec.expires_at else None,
        **res,
    }


@router.post("/unblock")
def unblock_ip(
    payload: schemas.UnblockIPRequest,
    admin: models.User = Depends(require_security_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    try:
        res = ip_blocker_service.unblock_ip(payload.ip_address, confirmed=payload.confirmed)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc

    now = datetime.now(timezone.utc)
    active = (
        db.query(models.BlockedIP)
        .filter(
            models.BlockedIP.ip_address == str(res["ip"]),
            models.BlockedIP.block_status == "ACTIVE",
        )
        .all()
    )
    for row in active:
        row.block_status = "UNBLOCKED"
        row.unblocked_by_id = admin.id
        row.unblocked_at = now
    db.add(
        models.PreventionHistoryRecord(
            ip_address=str(res["ip"]),
            action="UNBLOCK",
            reason="Operator manual unblock",
            adapter=str(res.get("adapter", ip_blocker_service.adapter.adapter_name)),
            ips_mode=ip_blocker_service.mode.value,
            simulated=bool(res.get("simulated", True)),
            outcome="SUCCESS",
            verified=bool(res.get("verified_removed", False)),
            actor_user_id=admin.id,
        )
    )
    db.commit()

    repositories.log_system_event(
        db, "INFO", "PREVENTION", f"Unblocked IP {res['ip']}", actor_user_id=admin.id
    )
    repositories.log_audit_event(
        db,
        action="IPS_UNBLOCK_IP",
        target_resource=str(res["ip"]),
        outcome="SUCCESS",
        actor_user_id=admin.id,
        actor_username=admin.username,
    )
    return res


@router.get("/history")
def prevention_history(
    _user: models.User = Depends(require_any_authenticated),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    rows = db.query(models.BlockedIP).order_by(desc(models.BlockedIP.created_at)).limit(200).all()
    events = db.query(models.PreventionHistoryRecord).order_by(desc(models.PreventionHistoryRecord.created_at)).limit(200).all()
    return {
        "items": [
            {
                "id": r.id,
                "ip_address": r.ip_address,
                "reason": r.reason,
                "block_status": r.block_status,
                "firewall_adapter": r.firewall_adapter,
                "ips_mode": r.ips_mode,
                "expires_at": r.expires_at.isoformat() if r.expires_at else None,
                "created_at": r.created_at.isoformat() if r.created_at else None,
                "unblocked_at": r.unblocked_at.isoformat() if r.unblocked_at else None,
            }
            for r in rows
        ],
        "events": [
            {
                "id": e.id,
                "ip_address": e.ip_address,
                "action": e.action,
                "reason": e.reason,
                "adapter": e.adapter,
                "ips_mode": e.ips_mode,
                "simulated": e.simulated,
                "outcome": e.outcome,
                "verified": e.verified,
                "created_at": e.created_at.isoformat() if e.created_at else None,
            }
            for e in events
        ],
    }


@router.get("/rules")
def list_security_rules(
    _user: models.User = Depends(require_any_authenticated),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    rules = db.query(models.SecurityRuleRecord).order_by(models.SecurityRuleRecord.rule_code.asc()).all()
    return {
        "items": [
            {
                "id": r.id,
                "rule_code": r.rule_code,
                "name": r.name,
                "description": r.description,
                "condition_type": r.condition_type,
                "threshold": r.threshold,
                "action": r.action,
                "is_enabled": r.is_enabled,
            }
            for r in rules
        ]
    }
