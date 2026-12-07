"""Database repository helper queries for pagination, filtering, and persistence."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import desc, func
from sqlalchemy.orm import Session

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
