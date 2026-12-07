"""Intrusion Prevention System (IPS) blocklist, blocking/unblocking, and history routes."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import desc
from sqlalchemy.orm import Session

from backend.app.config import get_settings
from backend.app.database import models, repositories, schemas
from backend.app.database.connection import get_db
from backend.app.dependencies import require_admin, require_any_authenticated
from prevention.firewall_manager import create_firewall_adapter
from prevention.ip_blocker import IPBlockerService, IPSMode

router = APIRouter(prefix="/api/prevention", tags=["Prevention"])

_settings = get_settings()
ip_blocker_service = IPBlockerService(
    adapter=create_firewall_adapter(_settings.FIREWALL_ADAPTER),
    mode=IPSMode(_settings.IPS_MODE),
    protected_ips=_settings.protected_ips_set,
)


@router.get("/status")
def get_prevention_status(
    _user: models.User = Depends(require_any_authenticated),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    active_count = db.query(models.BlockedIP).filter(models.BlockedIP.block_status == "ACTIVE").count()
    return {
        "ips_mode": ip_blocker_service.mode.value,
        "firewall_adapter": ip_blocker_service.adapter.adapter_name,
        "is_simulated": ip_blocker_service.adapter.adapter_name == "simulated",
        "protected_ips": sorted(ip_blocker_service.protected_ips),
        "active_blocks": active_count,
    }


@router.get("/blocklist")
def get_blocklist(
    _user: models.User = Depends(require_any_authenticated),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    now = datetime.now(timezone.utc)
    active_rows = (
        db.query(models.BlockedIP)
        .filter(models.BlockedIP.block_status == "ACTIVE")
        .order_by(desc(models.BlockedIP.created_at))
        .all()
    )
    # Mark expired entries automatically
    changed = False
    for row in active_rows:
        exp = row.expires_at
        if exp is not None:
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=timezone.utc)
            if exp <= now:
                row.block_status = "EXPIRED"
                changed = True
    if changed:
        db.commit()
        active_rows = (
            db.query(models.BlockedIP)
            .filter(models.BlockedIP.block_status == "ACTIVE")
            .order_by(desc(models.BlockedIP.created_at))
            .all()
        )

    return {
        "ips_mode": ip_blocker_service.mode.value,
        "firewall_adapter": ip_blocker_service.adapter.adapter_name,
        "protected_ips": sorted(ip_blocker_service.protected_ips),
        "items": [
            {
                "id": r.id,
                "ip_address": r.ip_address,
                "reason": r.reason,
                "block_status": r.block_status,
                "firewall_adapter": r.firewall_adapter,
                "ips_mode": r.ips_mode,
                "expires_at": r.expires_at.isoformat() if r.expires_at else None,
                "blocked_by_id": r.blocked_by_id,
                "created_at": r.created_at.isoformat() if r.created_at else None,
            }
            for r in active_rows
        ],
    }


@router.post("/block")
def block_ip(
    payload: schemas.BlockIPRequest,
    admin: models.User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    try:
        res = ip_blocker_service.block_ip(
            ip=payload.ip_address,
            reason=payload.reason,
            confirmed=payload.confirmed,
            duration_minutes=payload.duration_minutes,
            is_automatic=False,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    exp_dt = datetime.fromisoformat(res["expires_at"]) if res.get("expires_at") else None
    rec = models.BlockedIP(
        ip_address=str(res["ip"]),
        reason=payload.reason,
        block_status="ACTIVE",
        firewall_adapter=ip_blocker_service.adapter.adapter_name,
        ips_mode=ip_blocker_service.mode.value,
        expires_at=exp_dt,
        blocked_by_id=admin.id,
    )
    db.add(rec)
    db.add(
        models.PreventionHistoryRecord(
            ip_address=rec.ip_address,
            action="BLOCK",
            reason=payload.reason,
            adapter=rec.firewall_adapter,
            ips_mode=rec.ips_mode,
            simulated=bool(res.get("simulated", True)),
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
    admin: models.User = Depends(require_admin),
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
            adapter=ip_blocker_service.adapter.adapter_name,
            ips_mode=ip_blocker_service.mode.value,
            simulated=bool(res.get("simulated", True)),
            actor_user_id=admin.id,
        )
    )
    db.commit()

    repositories.log_system_event(
        db, "INFO", "PREVENTION", f"Unblocked IP {res['ip']}", actor_user_id=admin.id
    )
    return res


@router.get("/history")
def prevention_history(
    _user: models.User = Depends(require_any_authenticated),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    rows = db.query(models.BlockedIP).order_by(desc(models.BlockedIP.created_at)).limit(200).all()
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
        ]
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
