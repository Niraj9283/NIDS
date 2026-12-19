"""Database repository helper queries for pagination, filtering, and persistence."""

from __future__ import annotations

import hashlib
import hmac
import json
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import desc, func
from sqlalchemy.orm import Session

from backend.app.config import get_settings
from backend.app.database import models


def paginate_intrusion_logs(
    db: Session,
    page: int = 1,
    page_size: int = 25,
    search: Optional[str] = None,
    severity: Optional[str] = None,
    attack_category: Optional[str] = None,
    prediction: Optional[str] = None,
    source_ip: Optional[str] = None,
    days: Optional[int] = None,
    sort_by: str = "detected_at",
    sort_dir: str = "desc",
) -> Tuple[List[models.IntrusionLog], int]:
    query = db.query(models.IntrusionLog)
    if search:
        term = f"%{search.strip()}%"
        query = query.filter(
            (models.IntrusionLog.source_ip.ilike(term))
            | (models.IntrusionLog.destination_ip.ilike(term))
            | (models.IntrusionLog.attack_category.ilike(term))
        )
    if severity:
        query = query.filter(models.IntrusionLog.severity == severity.upper())
    if attack_category:
        query = query.filter(models.IntrusionLog.attack_category == attack_category)
    if prediction:
        query = query.filter(models.IntrusionLog.prediction == prediction)
    if source_ip:
        query = query.filter(models.IntrusionLog.source_ip == source_ip)
    if days is not None:
        cutoff = datetime.now(timezone.utc) - timedelta(days=days)
        query = query.filter(models.IntrusionLog.detected_at >= cutoff)

    total = query.count()
    allowed_sort = {
        "detected_at": models.IntrusionLog.detected_at,
        "risk_score": models.IntrusionLog.risk_score,
        "confidence": models.IntrusionLog.confidence,
        "severity": models.IntrusionLog.severity,
    }
    sort_col = allowed_sort.get(sort_by, models.IntrusionLog.detected_at)
    query = query.order_by(sort_col.asc() if sort_dir.lower() == "asc" else desc(sort_col))
    items = query.offset((page - 1) * page_size).limit(page_size).all()
    return items, total


def log_system_event(
    db: Session,
    level: str,
    category: str,
    message: str,
    actor_user_id: Optional[int] = None,
    metadata: Optional[Dict[str, Any]] = None,
) -> models.SystemLog:
    rec = models.SystemLog(
        level=level.upper(),
        category=category,
        message=message,
        actor_user_id=actor_user_id,
        metadata_json=metadata or {},
    )
    db.add(rec)
    db.commit()
    db.refresh(rec)
    return rec


def _compute_audit_hash(
    previous_hash: str,
    created_at_iso: str,
    actor_username: str,
    action: str,
    target_resource: str,
    outcome: str,
    details: Dict[str, Any],
) -> str:
    payload = json.dumps(
        {
            "previous_hash": previous_hash,
            "created_at": created_at_iso,
            "actor_username": actor_username,
            "action": action,
            "target_resource": target_resource,
            "outcome": outcome,
            "details": details,
        },
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def log_audit_event(
    db: Session,
    action: str,
    target_resource: str,
    outcome: str = "SUCCESS",
    actor_user_id: Optional[int] = None,
    actor_username: str = "system",
    details: Optional[Dict[str, Any]] = None,
) -> models.AuditLog:
    now = datetime.now(timezone.utc)
    last = db.query(models.AuditLog).order_by(desc(models.AuditLog.id)).first()
    prev_hash = (last.event_hash if last and last.event_hash else "GENESIS")
    det = details or {}
    ev_hash = _compute_audit_hash(
        previous_hash=prev_hash,
        created_at_iso=now.isoformat(),
        actor_username=actor_username,
        action=action,
        target_resource=target_resource,
        outcome=outcome,
        details=det,
    )
    rec = models.AuditLog(
        actor_user_id=actor_user_id,
        actor_username=actor_username,
        action=action,
        target_resource=target_resource,
        outcome=outcome,
        details_json=det,
        previous_hash=prev_hash,
        event_hash=ev_hash,
        created_at=now,
    )
    db.add(rec)
    db.commit()
    db.refresh(rec)
    return rec


def verify_audit_chain(db: Session) -> Dict[str, Any]:
    """Verify hash-chain integrity across all AuditLog entries.

    Limitation: A hash chain provides tamper evidence, not absolute protection against
    a privileged attacker who can rewrite the entire database store and checkpoints.
    """
    rows = db.query(models.AuditLog).order_by(models.AuditLog.id.asc()).all()
    expected_prev = "GENESIS"
    for row in rows:
        if not row.event_hash or not row.previous_hash:
            continue
        if row.previous_hash != expected_prev:
            return {
                "valid": False,
                "entries_checked": len(rows),
                "broken_at_id": row.id,
                "reason": "Previous hash mismatch in audit chain.",
                "limitation": "Hash chain provides tamper evidence, not absolute protection against full-store rewrite.",
            }
        ts = row.created_at
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        recomputed = _compute_audit_hash(
            previous_hash=row.previous_hash,
            created_at_iso=ts.isoformat(),
            actor_username=row.actor_username,
            action=row.action,
            target_resource=row.target_resource,
            outcome=row.outcome,
            details=row.details_json or {},
        )
        if recomputed != row.event_hash:
            return {
                "valid": False,
                "entries_checked": len(rows),
                "broken_at_id": row.id,
                "reason": "Event content hash mismatch (record modified).",
                "limitation": "Hash chain provides tamper evidence, not absolute protection against full-store rewrite.",
            }
        expected_prev = row.event_hash

    return {
        "valid": True,
        "entries_checked": len(rows),
        "broken_at_id": None,
        "limitation": "Hash chain provides tamper evidence, not absolute protection against full-store rewrite.",
    }


def create_audit_checkpoint(db: Session, actor_username: str) -> models.AuditCheckpoint:
    last = db.query(models.AuditLog).order_by(desc(models.AuditLog.id)).first()
    last_id = last.id if last else 0
    last_hash = last.event_hash if (last and last.event_hash) else "GENESIS"
    secret = get_settings().SECRET_KEY.encode("utf-8")
    sig = hmac.new(secret, f"{last_id}:{last_hash}".encode("utf-8"), hashlib.sha256).hexdigest()
    cp = models.AuditCheckpoint(
        last_audit_id=last_id,
        last_event_hash=last_hash,
        signature_hmac=sig,
        created_by=actor_username,
    )
    db.add(cp)
    db.commit()
    db.refresh(cp)
    return cp
