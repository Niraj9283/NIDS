"""Security incident management, timeline, notes, and closure routes."""

from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import FileResponse
from sqlalchemy import desc
from sqlalchemy.orm import Session

from backend.app.database import models, repositories, schemas
from backend.app.database.connection import get_db
from backend.app.dependencies import (
    require_analyst_or_admin,
    require_any_authenticated,
    require_super_admin,
)
from backend.app.services.incident_service import (
    add_incident_note,
    close_incident,
    collect_incident_evidence,
    create_manual_incident,
    enrich_incident_public_ips,
    serialize_incident,
    update_incident_state,
    verify_evidence_integrity,
)
from backend.app.services.report_service import (
    generate_incident_json_report,
    generate_incident_pdf_report,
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
async def create_incident(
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
    await enrich_incident_public_ips(db, inc, actor=user)
    return serialize_incident(inc, include_details=True, db=db)


@router.get("/audit/verify")
def verify_audit_log_chain(
    user: models.User = Depends(require_super_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    result = repositories.verify_audit_chain(db)
    repositories.log_audit_event(
        db,
        action="AUDIT_CHAIN_VERIFY",
        target_resource="audit_logs",
        outcome="SUCCESS" if result.get("valid") else "FAILURE",
        actor_user_id=user.id,
        actor_username=user.username,
        details={"entries_checked": result.get("entries_checked"), "valid": result.get("valid")},
    )
    return result


@router.post("/audit/checkpoint", status_code=status.HTTP_201_CREATED)
def create_audit_log_checkpoint(
    user: models.User = Depends(require_super_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    cp = repositories.create_audit_checkpoint(db, actor_username=user.username)
    repositories.log_audit_event(
        db,
        action="AUDIT_CHECKPOINT_CREATE",
        target_resource=f"audit_checkpoint:{cp.id}",
        actor_user_id=user.id,
        actor_username=user.username,
        details={"last_audit_id": cp.last_audit_id, "last_event_hash": cp.last_event_hash},
    )
    return {
        "id": cp.id,
        "last_audit_id": cp.last_audit_id,
        "last_event_hash": cp.last_event_hash,
        "signature_hmac": cp.signature_hmac,
        "created_by": cp.created_by,
        "created_at": cp.created_at.isoformat() if cp.created_at else None,
    }


@router.get("/{incident_id}")
def get_incident(
    incident_id: int,
    _user: models.User = Depends(require_any_authenticated),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    inc = db.query(models.Incident).filter(models.Incident.id == incident_id).first()
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")
    return serialize_incident(inc, include_details=True, db=db)


@router.post("/{incident_id}/enrich")
async def enrich_incident(
    incident_id: int,
    user: models.User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    inc = db.query(models.Incident).filter(models.Incident.id == incident_id).first()
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")
    enrichment = await enrich_incident_public_ips(db, inc, actor=user)
    return {**serialize_incident(inc, include_details=True, db=db), "enrichment": enrichment}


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
    try:
        inc = update_incident_state(
            db=db,
            incident=inc,
            actor=user,
            status=payload.status,
            severity=payload.severity,
            assigned_to_id=payload.assigned_to_id,
            resolution_reason=payload.resolution_reason,
            expected_version=payload.version,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    return serialize_incident(inc, include_details=True, db=db)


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
    repositories.log_audit_event(
        db,
        action="INCIDENT_CLOSE",
        target_resource=f"incident:{inc.id}",
        actor_user_id=user.id,
        actor_username=user.username,
        details={"resolution_summary": payload.resolution_summary},
    )
    return serialize_incident(inc, include_details=True, db=db)


@router.get("/{incident_id}/evidence")
def list_incident_evidence(
    incident_id: int,
    user: models.User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    inc = db.query(models.Incident).filter(models.Incident.id == incident_id).first()
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")
    rows = (
        db.query(models.DigitalEvidence)
        .filter(models.DigitalEvidence.incident_id == inc.id)
        .order_by(desc(models.DigitalEvidence.created_at))
        .all()
    )
    repositories.log_audit_event(
        db,
        action="EVIDENCE_ACCESS",
        target_resource=f"incident:{inc.id}:evidence",
        actor_user_id=user.id,
        actor_username=user.username,
        details={"count": len(rows)},
    )
    return {
        "incident_id": inc.id,
        "count": len(rows),
        "items": [
            {
                "id": ev.id,
                "evidence_type": ev.evidence_type,
                "title": ev.title,
                "sha256_hash": ev.sha256_hash,
                "collected_by_username": ev.collected_by_username,
                "created_at": ev.created_at.isoformat() if ev.created_at else None,
                "content_json": ev.content_json,
            }
            for ev in rows
        ],
    }


@router.post("/{incident_id}/evidence/collect", status_code=status.HTTP_201_CREATED)
def collect_evidence_route(
    incident_id: int,
    user: models.User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    inc = db.query(models.Incident).filter(models.Incident.id == incident_id).first()
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")
    created = collect_incident_evidence(db, inc, actor=user)
    repositories.log_audit_event(
        db,
        action="EVIDENCE_COLLECT",
        target_resource=f"incident:{inc.id}:evidence",
        actor_user_id=user.id,
        actor_username=user.username,
        details={"collected_count": len(created)},
    )
    return {
        "incident_id": inc.id,
        "collected_count": len(created),
        "items": [
            {
                "id": ev.id,
                "evidence_type": ev.evidence_type,
                "title": ev.title,
                "sha256_hash": ev.sha256_hash,
                "collected_by_username": ev.collected_by_username,
                "created_at": ev.created_at.isoformat() if ev.created_at else None,
            }
            for ev in created
        ],
    }


@router.get("/{incident_id}/evidence/{evidence_id}/verify")
def verify_evidence_route(
    incident_id: int,
    evidence_id: int,
    user: models.User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    ev = (
        db.query(models.DigitalEvidence)
        .filter(
            models.DigitalEvidence.id == evidence_id,
            models.DigitalEvidence.incident_id == incident_id,
        )
        .first()
    )
    if ev is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Evidence record not found.")
    res = verify_evidence_integrity(ev)
    is_valid = res["integrity_valid"]
    repositories.log_audit_event(
        db,
        action="EVIDENCE_VERIFY",
        target_resource=f"evidence:{ev.id}",
        outcome="SUCCESS" if is_valid else "FAILURE",
        actor_user_id=user.id,
        actor_username=user.username,
        details={"incident_id": incident_id, "valid": is_valid},
    )
    return {**res, "valid": is_valid}


@router.delete("/{incident_id}/evidence/{evidence_id}")
def delete_evidence_forbidden(
    incident_id: int,
    evidence_id: int,
    user: models.User = Depends(require_any_authenticated),
    db: Session = Depends(get_db),
) -> None:
    repositories.log_audit_event(
        db,
        action="EVIDENCE_DELETE_DENIED",
        target_resource=f"incident:{incident_id}:evidence:{evidence_id}",
        outcome="FAILURE",
        actor_user_id=user.id,
        actor_username=user.username,
        details={"reason": "Digital evidence vault is immutable; deletion is prohibited."},
    )
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Digital evidence records are immutable and cannot be deleted.",
    )


@router.get("/{incident_id}/export")
def export_incident_report(
    incident_id: int,
    format: str = Query(default="pdf", pattern="^(pdf|json)$"),
    user: models.User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
) -> FileResponse:
    inc = db.query(models.Incident).filter(models.Incident.id == incident_id).first()
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")
    data = serialize_incident(inc, include_details=True, db=db)
    if format == "json":
        path = generate_incident_json_report(data)
        media_type = "application/json"
    else:
        path = generate_incident_pdf_report(data)
        media_type = "application/pdf"
    repositories.log_audit_event(
        db,
        action="INCIDENT_REPORT_EXPORT",
        target_resource=f"incident:{inc.id}",
        actor_user_id=user.id,
        actor_username=user.username,
        details={"format": format, "filename": path.name},
    )
    return FileResponse(path=str(path), media_type=media_type, filename=path.name)
