"""Incident investigation lifecycle, timeline, notes, and closure service."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import desc
from sqlalchemy.orm import Session

from backend.app.database import models

VALID_TRANSITIONS: Dict[str, set[str]] = {
    "NEW": {"TRIAGED", "INVESTIGATING", "FALSE_POSITIVE", "CLOSED"},
    "OPEN": {"TRIAGED", "INVESTIGATING", "CONTAINMENT_PENDING", "CONTAINED", "RESOLVED", "FALSE_POSITIVE", "CLOSED"},
    "TRIAGED": {"INVESTIGATING", "CONTAINMENT_PENDING", "FALSE_POSITIVE", "CLOSED"},
    "INVESTIGATING": {"CONTAINMENT_PENDING", "CONTAINED", "RESOLVED", "FALSE_POSITIVE", "CLOSED"},
    "CONTAINMENT_PENDING": {"CONTAINED", "INVESTIGATING", "RESOLVED", "CLOSED"},
    "CONTAINED": {"RESOLVED", "CLOSED", "INVESTIGATING"},
    "RESOLVED": {"CLOSED", "INVESTIGATING"},
    "FALSE_POSITIVE": {"CLOSED", "INVESTIGATING"},
    "CLOSED": {"INVESTIGATING"},
}


def compute_evidence_hash(content_json: Dict[str, Any]) -> str:
    canonical = json.dumps(content_json, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def store_evidence(
    db: Session,
    incident: models.Incident,
    evidence_type: str,
    title: str,
    content_json: Dict[str, Any],
    actor: Optional[models.User] = None,
) -> models.DigitalEvidence:
    sha = compute_evidence_hash(content_json)
    rec = models.DigitalEvidence(
        incident_id=incident.id,
        evidence_type=evidence_type,
        title=title,
        content_json=content_json,
        sha256_hash=sha,
        collected_by_id=actor.id if actor else None,
        collected_by_username=actor.username if actor else "system",
    )
    db.add(rec)
    db.commit()
    db.refresh(rec)
    return rec


def verify_evidence_integrity(ev: models.DigitalEvidence) -> Dict[str, Any]:
    recomputed = compute_evidence_hash(ev.content_json or {})
    return {
        "evidence_id": ev.id,
        "incident_id": ev.incident_id,
        "expected_sha256": ev.sha256_hash,
        "computed_sha256": recomputed,
        "integrity_valid": recomputed == ev.sha256_hash,
    }


def collect_incident_evidence(
    db: Session,
    incident: models.Incident,
    actor: models.User,
) -> List[models.DigitalEvidence]:
    """Snapshot detection logs, flows, SHAP explanations, and threat intel into DigitalEvidence vault."""
    collected: List[models.DigitalEvidence] = []
    logs = (
        db.query(models.IntrusionLog)
        .filter(
            (models.IntrusionLog.source_ip == incident.primary_source_ip)
            | (models.IntrusionLog.destination_ip == incident.primary_source_ip)
        )
        .order_by(desc(models.IntrusionLog.detected_at))
        .limit(10)
        .all()
    )
    for l in logs:
        collected.append(
            store_evidence(
                db,
                incident,
                "DETECTION_RESULT",
                f"IntrusionLog #{l.id} ({l.attack_category})",
                {
                    "log_id": l.id,
                    "source_ip": l.source_ip,
                    "destination_ip": l.destination_ip,
                    "protocol": l.protocol,
                    "destination_port": l.destination_port,
                    "detection_category": l.detection_category,
                    "attack_category": l.attack_category,
                    "confidence": l.confidence,
                    "risk_score": l.risk_score,
                    "model_breakdown": l.model_breakdown_json,
                },
                actor=actor,
            )
        )
        if l.explanation_json:
            collected.append(
                store_evidence(
                    db,
                    incident,
                    "MODEL_EXPLANATION",
                    f"SHAP Explanation for Log #{l.id}",
                    l.explanation_json,
                    actor=actor,
                )
            )
    ti_rows = (
        db.query(models.ThreatIntelligenceRecord)
        .filter(models.ThreatIntelligenceRecord.ip_address == incident.primary_source_ip)
        .order_by(desc(models.ThreatIntelligenceRecord.id))
        .limit(3)
        .all()
    )
    for t in ti_rows:
        collected.append(
            store_evidence(
                db,
                incident,
                "THREAT_INTEL",
                f"Threat Intel ({t.provider}) for {t.ip_address}",
                {
                    "ip_address": t.ip_address,
                    "provider": t.provider,
                    "is_malicious": t.is_malicious,
                    "reputation_score": t.reputation_score,
                    "country": t.country,
                    "isp": t.isp,
                },
                actor=actor,
            )
        )
    if not collected:
        collected.append(
            store_evidence(
                db,
                incident,
                "INCIDENT_SNAPSHOT",
                f"Incident {incident.incident_code}",
                {
                    "incident_id": incident.id,
                    "incident_code": incident.incident_code,
                    "title": incident.title,
                    "summary": incident.summary,
                    "severity": incident.severity,
                    "status": incident.status,
                    "primary_source_ip": incident.primary_source_ip,
                    "timeline": incident.timeline_json or [],
                },
                actor=actor,
            )
        )
    _append_timeline(incident, f"Collected {len(collected)} SHA-256 hashed evidence item(s) into vault", actor.username)
    db.commit()
    return collected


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
    resolution_reason: Optional[str] = None,
    expected_version: Optional[int] = None,
) -> models.Incident:
    if expected_version is not None and incident.version != expected_version:
        raise RuntimeError(
            f"Concurrent modification detected: incident version is {incident.version}, expected {expected_version}."
        )
    changes = []
    if status is not None and status != incident.status:
        allowed = VALID_TRANSITIONS.get(incident.status, set())
        if status not in allowed:
            raise ValueError(f"Invalid incident state transition: {incident.status} -> {status}")
        changes.append(f"Status changed {incident.status} -> {status}")
        incident.status = status
    if severity is not None and severity != incident.severity:
        changes.append(f"Severity changed {incident.severity} -> {severity}")
        incident.severity = severity
    if assigned_to_id is not None:
        incident.assigned_to_id = assigned_to_id
        changes.append(f"Assigned to analyst user_id={assigned_to_id}")
    if resolution_reason is not None:
        incident.resolution_reason = resolution_reason

    if changes:
        incident.version += 1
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


def serialize_incident(
    inc: models.Incident,
    include_details: bool = False,
    db: Optional[Session] = None,
) -> Dict[str, Any]:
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
        "resolution_reason": inc.resolution_reason,
        "version": inc.version,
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
        if db is not None:
            from sqlalchemy import desc
            from backend.app.services.correlation_service import correlate_attack_campaigns
            from backend.app.services.detection_service import behaviour_analyzer
            from backend.app.services.threat_intelligence import is_public_ip

            logs = (
                db.query(models.IntrusionLog)
                .filter(
                    (models.IntrusionLog.source_ip == inc.primary_source_ip)
                    | (models.IntrusionLog.destination_ip == inc.primary_source_ip)
                )
                .order_by(desc(models.IntrusionLog.detected_at))
                .limit(20)
                .all()
            )
            data["detection_evidence"] = [
                {
                    "id": l.id,
                    "source_ip": l.source_ip,
                    "destination_ip": l.destination_ip,
                    "destination_port": l.destination_port,
                    "protocol": l.protocol,
                    "detection_category": l.detection_category,
                    "attack_category": l.attack_category,
                    "confidence": l.confidence,
                    "risk_score": l.risk_score,
                    "severity": l.severity,
                    "detected_at": l.detected_at.isoformat() if l.detected_at else None,
                }
                for l in logs
            ]
            data["shap_explanation"] = logs[0].explanation_json if logs else None

            seen_mitre = {}
            for l in logs:
                for m in (l.mitre_mappings_json or []):
                    tid = m.get("technique_id")
                    if tid and tid not in seen_mitre:
                        seen_mitre[tid] = m
            data["mitre_mappings"] = list(seen_mitre.values())

            flows = (
                db.query(models.NetworkFlow)
                .filter(
                    (models.NetworkFlow.source_ip == inc.primary_source_ip)
                    | (models.NetworkFlow.destination_ip == inc.primary_source_ip)
                )
                .order_by(desc(models.NetworkFlow.captured_at))
                .limit(20)
                .all()
            )
            data["related_flows"] = [
                {
                    "id": f.id,
                    "source_ip": f.source_ip,
                    "destination_ip": f.destination_ip,
                    "source_port": f.source_port,
                    "destination_port": f.destination_port,
                    "protocol": f.protocol,
                    "packet_count": f.packet_count,
                    "total_bytes": f.total_bytes,
                    "captured_at": f.captured_at.isoformat() if f.captured_at else None,
                }
                for f in flows
            ]

            candidate_ips = sorted({inc.primary_source_ip} | set(inc.affected_assets_json or []))
            ip_reps = []
            for ip in candidate_ips:
                if not is_public_ip(ip):
                    ip_reps.append({"ip_address": ip, "scope": "INTERNAL_PRIVATE", "provider": "local_telemetry", "is_malicious": None})
                    continue
                ti = (
                    db.query(models.ThreatIntelligenceRecord)
                    .filter(models.ThreatIntelligenceRecord.ip_address == ip)
                    .order_by(desc(models.ThreatIntelligenceRecord.id))
                    .first()
                )
                if ti is not None:
                    ip_reps.append(
                        {
                            "ip_address": ti.ip_address,
                            "scope": "PUBLIC",
                            "provider": ti.provider,
                            "is_malicious": ti.is_malicious,
                            "reputation_score": ti.reputation_score,
                            "country": ti.country,
                            "isp": ti.isp,
                            "last_checked_at": ti.last_checked_at.isoformat() if ti.last_checked_at else None,
                        }
                    )
                else:
                    ip_reps.append({"ip_address": ip, "scope": "PUBLIC", "provider": "not_enriched", "is_malicious": None})
            data["ip_reputation"] = ip_reps
            data["behavioural_anomalies"] = behaviour_analyzer.host_summary(inc.primary_source_ip, window_key="5m")
            camps = correlate_attack_campaigns(db, window_minutes=1440).get("campaigns", [])
            data["related_campaigns"] = [c for c in camps if inc.primary_source_ip in c.get("related_hosts", [])]
            ev_rows = (
                db.query(models.DigitalEvidence)
                .filter(models.DigitalEvidence.incident_id == inc.id)
                .order_by(desc(models.DigitalEvidence.id))
                .all()
            )
            data["evidence"] = [
                {
                    "id": e.id,
                    "evidence_type": e.evidence_type,
                    "title": e.title,
                    "sha256_hash": e.sha256_hash,
                    "collected_by_username": e.collected_by_username,
                    "created_at": e.created_at.isoformat() if e.created_at else None,
                }
                for e in ev_rows
            ]
    return data


async def enrich_incident_public_ips(
    db: Session,
    incident: models.Incident,
    actor: Optional[models.User] = None,
) -> Dict[str, Any]:
    """Automatically enrich public IPs associated with an incident while skipping private/reserved IPs."""
    from backend.app.services.threat_intelligence import is_public_ip, threat_intel_service

    unique_ips = []
    seen = set()
    for ip in [incident.primary_source_ip, *(incident.affected_assets_json or [])]:
        if ip and ip not in seen:
            seen.add(ip)
            unique_ips.append(ip)

    results = []
    known_indicators = []
    for ip in unique_ips:
        if not is_public_ip(ip):
            results.append({"ip_address": ip, "scope": "INTERNAL_PRIVATE", "external_lookup_skipped": True})
            continue
        res = await threat_intel_service.lookup_ip(db, ip, user_id=actor.id if actor else None)
        results.append(res)
        if res.get("is_malicious"):
            known_indicators.append(ip)

    _append_timeline(
        incident,
        f"Threat intelligence enrichment completed for {len(unique_ips)} IP(s); known malicious indicators: {known_indicators or 'none'}",
        actor.username if actor else "system",
    )
    db.commit()
    db.refresh(incident)
    return {"enriched_ips": results, "known_indicators": known_indicators}
