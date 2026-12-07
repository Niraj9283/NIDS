"""Incident investigation lifecycle, timeline, notes, and closure service."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, Optional

from sqlalchemy.orm import Session

from backend.app.database import models


def _append_timeline(incident: models.Incident, event: str, actor: str) -> None:
    tl = list(incident.timeline_json or [])
    tl.append(
        {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "actor": actor,
            "event": event,
        }
    )
    incident.timeline_json = tl


def create_manual_incident(
    db: Session,
    title: str,
    summary: str,
    severity: str,
    primary_source_ip: str,
    actor: models.User,
) -> models.Incident:
    ts_part = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    inc = models.Incident(
        incident_code=f"INC-{ts_part}",
        title=title,
        summary=summary,
        severity=severity.upper(),
        status="OPEN",
        primary_source_ip=primary_source_ip,
        affected_assets_json=[],
        timeline_json=[
            {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "actor": actor.username,
                "event": "Incident created manually",
            }
        ],
        alert_count=0,
        max_risk_score=0,
        assigned_to_id=actor.id,
    )
    db.add(inc)
    db.add(
        models.AuditLog(
            actor_user_id=actor.id,
            actor_username=actor.username,
            action="INCIDENT_CREATE",
            target_resource=inc.incident_code,
            details_json={"severity": inc.severity, "source_ip": primary_source_ip},
        )
    )
    db.commit()
    db.refresh(inc)
    return inc


def update_incident_state(
    db: Session,
    incident: models.Incident,
    actor: models.User,
    status: Optional[str] = None,
    severity: Optional[str] = None,
    assigned_to_id: Optional[int] = None,
) -> models.Incident:
    changes = []
    if status is not None and status != incident.status:
        changes.append(f"Status changed {incident.status} -> {status}")
        incident.status = status
    if severity is not None and severity != incident.severity:
        changes.append(f"Severity changed {incident.severity} -> {severity}")
        incident.severity = severity
    if assigned_to_id is not None:
        incident.assigned_to_id = assigned_to_id
        changes.append(f"Assigned to analyst user_id={assigned_to_id}")

    if changes:
        _append_timeline(incident, "; ".join(changes), actor.username)
    db.commit()
    db.refresh(incident)
    return incident


def add_incident_note(
    db: Session,
    incident: models.Incident,
    note_text: str,
    actor: models.User,
) -> models.IncidentNote:
    note = models.IncidentNote(
        incident_id=incident.id,
        author_id=actor.id,
        author_username=actor.username,
        note=note_text,
    )
    db.add(note)
    _append_timeline(incident, f"Investigation note added: {note_text[:120]}", actor.username)
    db.commit()
    db.refresh(note)
    return note


def close_incident(
    db: Session,
    incident: models.Incident,
    resolution_summary: str,
    actor: models.User,
) -> models.Incident:
    incident.status = "CLOSED"
    incident.resolution_summary = resolution_summary
    _append_timeline(incident, f"Incident closed: {resolution_summary}", actor.username)
    db.add(
        models.AuditLog(
            actor_user_id=actor.id,
            actor_username=actor.username,
            action="INCIDENT_CLOSE",
            target_resource=incident.incident_code,
            details_json={"resolution_summary": resolution_summary},
        )
    )
    db.commit()
    db.refresh(incident)
    return incident


def serialize_incident(inc: models.Incident, include_details: bool = False) -> Dict[str, Any]:
    from backend.app.services.alert_service import alert_to_dict

    data: Dict[str, Any] = {
        "id": inc.id,
        "incident_code": inc.incident_code,
        "title": inc.title,
        "summary": inc.summary,
        "severity": inc.severity,
        "status": inc.status,
        "primary_source_ip": inc.primary_source_ip,
        "affected_assets": inc.affected_assets_json,
        "alert_count": inc.alert_count,
        "max_risk_score": inc.max_risk_score,
        "assigned_to_id": inc.assigned_to_id,
        "resolution_summary": inc.resolution_summary,
        "timeline": inc.timeline_json or [],
        "created_at": inc.created_at.isoformat() if inc.created_at else None,
        "updated_at": inc.updated_at.isoformat() if inc.updated_at else None,
    }
    if include_details:
        data["alerts"] = [alert_to_dict(a) for a in inc.alerts]
        data["notes"] = [
            {
                "id": n.id,
                "author_username": n.author_username,
                "note": n.note,
                "created_at": n.created_at.isoformat() if n.created_at else None,
            }
            for n in inc.notes
        ]
    return data
