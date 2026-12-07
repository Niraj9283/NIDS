"""Security incident management, timeline, notes, and closure routes."""

from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import desc
from sqlalchemy.orm import Session

from backend.app.database import models, schemas
from backend.app.database.connection import get_db
from backend.app.dependencies import require_analyst_or_admin, require_any_authenticated
from backend.app.services.incident_service import (
    add_incident_note,
    close_incident,
    create_manual_incident,
    serialize_incident,
    update_incident_state,
)

router = APIRouter(prefix="/api/incidents", tags=["Incidents"])


@router.get("")
def list_incidents(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
    status_filter: Optional[str] = Query(default=None, alias="status"),
    severity: Optional[str] = None,
    _user: models.User = Depends(require_any_authenticated),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    q = db.query(models.Incident)
    if status_filter:
        q = q.filter(models.Incident.status == status_filter.upper())
    if severity:
        q = q.filter(models.Incident.severity == severity.upper())
    total = q.count()
    items = q.order_by(desc(models.Incident.updated_at)).offset((page - 1) * page_size).limit(page_size).all()
    return {
        "page": page,
        "page_size": page_size,
        "total": total,
        "items": [serialize_incident(inc, include_details=False) for inc in items],
    }


@router.post("", status_code=status.HTTP_201_CREATED)
def create_incident(
    payload: schemas.IncidentCreateRequest,
    user: models.User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    inc = create_manual_incident(
        db=db,
        title=payload.title,
        summary=payload.summary,
        severity=payload.severity,
        primary_source_ip=payload.primary_source_ip,
        actor=user,
    )
    return serialize_incident(inc, include_details=True)


@router.get("/{incident_id}")
def get_incident(
    incident_id: int,
    _user: models.User = Depends(require_any_authenticated),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    inc = db.query(models.Incident).filter(models.Incident.id == incident_id).first()
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")
    return serialize_incident(inc, include_details=True)


@router.patch("/{incident_id}")
def patch_incident(
    incident_id: int,
    payload: schemas.IncidentUpdateRequest,
    user: models.User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    inc = db.query(models.Incident).filter(models.Incident.id == incident_id).first()
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")
    inc = update_incident_state(
        db=db,
        incident=inc,
        actor=user,
        status=payload.status,
        severity=payload.severity,
        assigned_to_id=payload.assigned_to_id,
    )
    return serialize_incident(inc, include_details=True)


@router.post("/{incident_id}/notes", status_code=status.HTTP_201_CREATED)
def post_incident_note(
    incident_id: int,
    payload: schemas.IncidentNoteRequest,
    user: models.User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    inc = db.query(models.Incident).filter(models.Incident.id == incident_id).first()
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")
    note = add_incident_note(db=db, incident=inc, note_text=payload.note, actor=user)
    return {
        "id": note.id,
        "incident_id": note.incident_id,
        "author_username": note.author_username,
        "note": note.note,
        "created_at": note.created_at.isoformat() if note.created_at else None,
    }


@router.post("/{incident_id}/close")
def close_incident_route(
    incident_id: int,
    payload: schemas.IncidentCloseRequest,
    user: models.User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    inc = db.query(models.Incident).filter(models.Incident.id == incident_id).first()
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")
    inc = close_incident(db=db, incident=inc, resolution_summary=payload.resolution_summary, actor=user)
    return serialize_incident(inc, include_details=True)
