"""SOC Alerts management routes."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import desc
from sqlalchemy.orm import Session

from backend.app.database import models, schemas
from backend.app.database.connection import get_db
from backend.app.dependencies import require_analyst_or_admin, require_any_authenticated
from backend.app.services.alert_service import alert_to_dict

router = APIRouter(prefix="/api/alerts", tags=["Alerts"])


@router.get("")
def list_alerts(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
    severity: Optional[str] = None,
    status_filter: Optional[str] = Query(default=None, alias="status"),
    _user: models.User = Depends(require_any_authenticated),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    q = db.query(models.Alert)
    if severity:
        q = q.filter(models.Alert.severity == severity.upper())
    if status_filter:
        q = q.filter(models.Alert.status == status_filter.upper())
    total = q.count()
    items = q.order_by(desc(models.Alert.created_at)).offset((page - 1) * page_size).limit(page_size).all()
    return {
        "page": page,
        "page_size": page_size,
        "total": total,
        "items": [alert_to_dict(a) for a in items],
    }


@router.get("/{alert_id}")
def get_alert(
    alert_id: int,
    _user: models.User = Depends(require_any_authenticated),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    alert = db.query(models.Alert).filter(models.Alert.id == alert_id).first()
    if alert is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found.")
    return alert_to_dict(alert)


@router.patch("/{alert_id}")
def update_alert(
    alert_id: int,
    payload: schemas.AlertUpdateRequestExtended,
    _user: models.User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    alert = db.query(models.Alert).filter(models.Alert.id == alert_id).first()
    if alert is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found.")
    if payload.status is not None:
        alert.status = payload.status
    if payload.assigned_to_id is not None:
        alert.assigned_to_id = payload.assigned_to_id
    if payload.resolution_notes is not None:
        alert.resolution_notes = payload.resolution_notes
    db.commit()
    db.refresh(alert)
    return alert_to_dict(alert)


@router.post("/{alert_id}/resolve")
def resolve_alert(
    alert_id: int,
    payload: schemas.AlertResolveRequest,
    user: models.User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    alert = db.query(models.Alert).filter(models.Alert.id == alert_id).first()
    if alert is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found.")
    alert.status = payload.status
    alert.resolution_notes = payload.resolution_notes
    alert.resolved_by_id = user.id
    alert.resolved_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(alert)
    return alert_to_dict(alert)
