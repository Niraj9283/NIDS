"""Downloadable PDF and CSV security report generation backed strictly by database records."""

from __future__ import annotations

import csv
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy import desc, func
from sqlalchemy.orm import Session

from backend.app.config import get_settings
from backend.app.database import models
from backend.app.services.model_manager import model_manager


def generate_csv_report(
    db: Session,
    severity: Optional[str] = None,
    attack_category: Optional[str] = None,
    source_ip: Optional[str] = None,
    prediction: Optional[str] = None,
    days: int = 30,
) -> Path:
    settings = get_settings()
    out_dir = Path(settings.REPORTS_DIR)
    out_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    file_path = out_dir / f"sentinelx_intrusion_report_{ts}.csv"

    cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    query = db.query(models.IntrusionLog).filter(models.IntrusionLog.detected_at >= cutoff)
    if severity:
        query = query.filter(models.IntrusionLog.severity == severity.upper())
    if attack_category:
        query = query.filter(models.IntrusionLog.attack_category == attack_category)
    if source_ip:
        query = query.filter(models.IntrusionLog.source_ip == source_ip)
    if prediction:
        query = query.filter(models.IntrusionLog.prediction == prediction)

    rows = query.order_by(desc(models.IntrusionLog.detected_at)).limit(10_000).all()

    with open(file_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow([
            "id", "detected_at", "source_ip", "destination_ip", "protocol",
            "destination_port", "prediction", "attack_category", "confidence",
            "anomaly_score", "risk_score", "severity", "recommended_action", "is_synthetic_sample",
        ])
        for r in rows:
            writer.writerow([
                r.id,
                r.detected_at.isoformat() if r.detected_at else "",
                r.source_ip,
                r.destination_ip,
                r.protocol,
                r.destination_port,
                r.prediction,
                r.attack_category,
                r.confidence,
                r.anomaly_score,
                r.risk_score,
                r.severity,
                r.recommended_action,
                r.is_synthetic_sample,
            ])
    return file_path


def generate_pdf_report(
    db: Session,
    report_type: str = "executive_summary",
    days: int = 30,
) -> Path:
    settings = get_settings()
    out_dir = Path(settings.REPORTS_DIR)
    out_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    file_path = out_dir / f"sentinelx_{report_type}_{ts}.pdf"

    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(days=days)

    total_flows = db.query(models.NetworkFlow).filter(models.NetworkFlow.captured_at >= cutoff).count()
    logs = db.query(models.IntrusionLog).filter(models.IntrusionLog.detected_at >= cutoff).all()
    incidents = db.query(models.Incident).filter(models.Incident.created_at >= cutoff).order_by(desc(models.Incident.max_risk_score)).limit(10).all()

    sev_counts: Dict[str, int] = {}
    cat_counts: Dict[str, int] = {}
    ip_counts: Dict[str, int] = {}
    for l in logs:
        sev_counts[l.severity] = sev_counts.get(l.severity, 0) + 1
        if l.prediction != "Benign":
            cat_counts[l.attack_category] = cat_counts.get(l.attack_category, 0) + 1
            ip_counts[l.source_ip] = ip_counts.get(l.source_ip, 0) + 1

    top_ips = sorted(ip_counts.items(), key=lambda x: x[1], reverse=True)[:10]

    doc = SimpleDocTemplate(str(file_path), pagesize=letter)
    styles = getSampleStyleSheet()
    story: List[Any] = []

    story.append(Paragraph("SENTINELX — SECURITY OPERATIONS REPORT", styles["Title"]))
    story.append(Paragraph(f"Report Type: {report_type.replace('_', ' ').title()}", styles["Heading3"]))
    story.append(Paragraph(f"Generated (UTC): {now.isoformat()}", styles["Normal"]))
    story.append(Paragraph(f"Monitoring Period: Last {days} days (since {cutoff.date().isoformat()})", styles["Normal"]))
    story.append(Spacer(1, 14))

    # Summary Table
    story.append(Paragraph("1. Traffic & Detection Summary", styles["Heading2"]))
    summary_data = [
        ["Metric", "Value"],
        ["Total Network Flows Recorded", str(total_flows)],
        ["Total Evaluated Flow Logs", str(len(logs))],
        ["Suspicious / Malicious Events", str(sum(cat_counts.values()))],
        ["Active/Recorded Incidents", str(len(incidents))],
    ]
    t = Table(summary_data, colWidths=[260, 200])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
    ]))
    story.append(t)
    story.append(Spacer(1, 12))

    # Severity Distribution
    story.append(Paragraph("2. Severity Distribution", styles["Heading2"]))
    sev_rows = [["Severity", "Count"]] + [[k, str(v)] for k, v in sorted(sev_counts.items())]
    if len(sev_rows) == 1:
        sev_rows.append(["No records", "0"])
    t_sev = Table(sev_rows, colWidths=[260, 200])
    t_sev.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
    ]))
    story.append(t_sev)
    story.append(Spacer(1, 12))

    # Top Suspicious IPs
    story.append(Paragraph("3. Top Suspicious Source IPs", styles["Heading2"]))
    ip_rows = [["Source IP", "Suspicious Events"]] + [[ip, str(cnt)] for ip, cnt in top_ips]
    if len(ip_rows) == 1:
        ip_rows.append(["None recorded", "0"])
    t_ip = Table(ip_rows, colWidths=[260, 200])
    t_ip.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
    ]))
    story.append(t_ip)
    story.append(Spacer(1, 12))

    # Model Performance
    story.append(Paragraph("4. AI Model Performance", styles["Heading2"]))
    model_rows = [["Model", "Status", "Accuracy", "F1-Score", "ROC-AUC"]]
    for m in model_manager.get_model_statuses():
        met = m.get("metrics")
        if met:
            model_rows.append([
                m["model_name"],
                m["status"],
                f"{met['accuracy']:.4f}",
                f"{met['f1_score']:.4f}",
                f"{met['roc_auc']:.4f}" if met.get("roc_auc") is not None else "N/A",
            ])
        else:
            model_rows.append([m["model_name"], "NOT_TRAINED", "-", "-", "-"])
    t_mod = Table(model_rows, colWidths=[110, 95, 85, 85, 85])
    t_mod.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
    ]))
    story.append(t_mod)
    story.append(Spacer(1, 12))

    # Recommended Investigation Steps
    story.append(Paragraph("5. Recommended Investigation Steps", styles["Heading2"]))
    steps = [
        "1. Validate CRITICAL and HIGH alerts by inspecting local SHAP feature attributions in Intrusion Logs.",
        "2. Enrich public suspicious source IPs via Threat Intelligence before applying firewall blocks.",
        "3. Confirm firewall containment actions in Prevention when repeated malicious flows are verified.",
        "4. Review Autoencoder false-positive rate and recalibrate anomaly threshold if traffic baselines shift.",
    ]
    for s in steps:
        story.append(Paragraph(s, styles["Normal"]))

    doc.build(story)
    return file_path


def _build_structured_incident_report(incident_data: Dict[str, Any]) -> Dict[str, Any]:
    """Assemble a structured incident report strictly from serialized DB incident data."""
    evidence_items = incident_data.get("evidence") or []
    timeline_items = incident_data.get("timeline") or []
    notes_items = incident_data.get("notes") or []
    mitre_items = incident_data.get("mitre_mappings") or []
    threat_intel = incident_data.get("threat_intel") or []
    behavioural = incident_data.get("behavioural_deviations") or []
    campaigns = incident_data.get("related_campaigns") or []
    detections = incident_data.get("detection_evidence") or []
    containment_actions = [
        ev for ev in timeline_items
        if "CONTAIN" in str(ev.get("event_type", "")).upper()
        or "BLOCK" in str(ev.get("event_type", "")).upper()
        or "CONTAIN" in str(ev.get("description", "")).upper()
    ]

    return {
        "report_generated_at": datetime.now(timezone.utc).isoformat(),
        "incident_overview": {
            "id": incident_data.get("id"),
            "title": incident_data.get("title"),
            "description": incident_data.get("description"),
            "status": incident_data.get("status"),
            "severity": incident_data.get("severity"),
            "confidence": incident_data.get("confidence"),
            "version": incident_data.get("version"),
            "assigned_to": incident_data.get("assigned_to_username"),
            "created_at": incident_data.get("created_at"),
            "updated_at": incident_data.get("updated_at"),
        },
        "detection_source": {
            "source_ips": incident_data.get("source_ips") or ([incident_data.get("source_ip")] if incident_data.get("source_ip") else []),
            "destination_ips": incident_data.get("destination_ips") or [],
            "related_flows_count": len(incident_data.get("related_flows") or []),
            "detection_evidence": detections,
            "ai_model_outputs": incident_data.get("ai_model_outputs") or [],
        },
        "evidence": [
            {
                "id": ev.get("id"),
                "evidence_type": ev.get("evidence_type"),
                "title": ev.get("title"),
                "sha256_hash": ev.get("sha256_hash"),
                "collected_by_username": ev.get("collected_by_username"),
                "created_at": ev.get("created_at"),
            }
            for ev in evidence_items
        ],
        "timeline": timeline_items,
        "impact_assessment": {
            "severity": incident_data.get("severity"),
            "affected_source_ips": incident_data.get("source_ips") or [],
            "affected_destination_ips": incident_data.get("destination_ips") or [],
            "related_flows_count": len(incident_data.get("related_flows") or []),
            "related_campaigns_count": len(campaigns),
            "related_campaigns": campaigns,
        },
        "mitre_mapping": mitre_items,
        "investigation_findings": {
            "shap_explanations": incident_data.get("shap_explanations") or [],
            "threat_intelligence": threat_intel,
            "behavioural_deviations": behavioural,
            "analyst_notes": notes_items,
        },
        "containment_actions": containment_actions,
        "resolution": {
            "status": incident_data.get("status"),
            "resolution_reason": incident_data.get("resolution_reason"),
            "resolution_summary": incident_data.get("resolution_summary"),
            "closed_at": incident_data.get("closed_at"),
        },
    }


def generate_incident_json_report(incident_data: Dict[str, Any]) -> Path:
    """Export a structured JSON report for a single incident backed by DB records."""
    settings = get_settings()
    reports_dir = Path(settings.REPORTS_DIR)
    reports_dir.mkdir(parents=True, exist_ok=True)
    inc_id = incident_data.get("id", "unknown")
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    file_path = reports_dir / f"sentinelx_incident_{inc_id}_{ts}.json"
    structured = _build_structured_incident_report(incident_data)
    file_path.write_text(json.dumps(structured, indent=2, default=str), encoding="utf-8")
    return file_path


def generate_incident_pdf_report(incident_data: Dict[str, Any]) -> Path:
    """Export a structured PDF report for a single incident backed by DB records."""
    settings = get_settings()
    reports_dir = Path(settings.REPORTS_DIR)
    reports_dir.mkdir(parents=True, exist_ok=True)
    inc_id = incident_data.get("id", "unknown")
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    file_path = reports_dir / f"sentinelx_incident_{inc_id}_{ts}.pdf"

    report = _build_structured_incident_report(incident_data)
    overview = report["incident_overview"]
    det_src = report["detection_source"]
    impact = report["impact_assessment"]
    findings = report["investigation_findings"]
    resolution = report["resolution"]

    doc = SimpleDocTemplate(str(file_path), pagesize=letter)
    styles = getSampleStyleSheet()
    story: List[Any] = []

    story.append(Paragraph(f"SentinelX Incident Report #{inc_id}", styles["Title"]))
    story.append(Paragraph(f"Generated: {report['report_generated_at']}", styles["Normal"]))
    story.append(Spacer(1, 12))

    # 1. Incident Overview
    story.append(Paragraph("1. Incident Overview", styles["Heading2"]))
    overview_rows = [
        ["Field", "Value"],
        ["Title", str(overview.get("title") or "-")],
        ["Status", str(overview.get("status") or "-")],
        ["Severity", str(overview.get("severity") or "-")],
        ["Confidence", str(overview.get("confidence") if overview.get("confidence") is not None else "-")],
        ["Assigned Analyst", str(overview.get("assigned_to") or "Unassigned")],
        ["Version", str(overview.get("version") or 1)],
        ["Created At", str(overview.get("created_at") or "-")],
    ]
    t_ov = Table(overview_rows, colWidths=[160, 320])
    t_ov.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
    ]))
    story.append(t_ov)
    if overview.get("description"):
        story.append(Spacer(1, 6))
        story.append(Paragraph(f"Description: {overview['description']}", styles["Normal"]))
    story.append(Spacer(1, 10))

    # 2. Detection Source & Impact Assessment
    story.append(Paragraph("2. Detection Source & Impact Assessment", styles["Heading2"]))
    story.append(Paragraph(f"Source IPs: {', '.join(impact['affected_source_ips']) or 'None'}", styles["Normal"]))
    story.append(Paragraph(f"Destination IPs: {', '.join(impact['affected_destination_ips']) or 'None'}", styles["Normal"]))
    story.append(Paragraph(
        f"Related Flows: {impact['related_flows_count']} | Detections: {len(det_src['detection_evidence'])} | Related Campaigns: {impact['related_campaigns_count']}",
        styles["Normal"],
    ))
    story.append(Spacer(1, 10))

    # 3. Digital Evidence Vault
    story.append(Paragraph("3. Digital Evidence Vault (SHA-256)", styles["Heading2"]))
    ev_rows = [["ID", "Type", "SHA-256 Hash", "Collected By"]]
    for ev in report["evidence"]:
        ev_rows.append([
            str(ev.get("id") or "-"),
            str(ev.get("evidence_type") or "-"),
            str(ev.get("sha256_hash") or "-")[:24] + "...",
            str(ev.get("collected_by_username") or "-"),
        ])
    if len(ev_rows) == 1:
        ev_rows.append(["-", "No evidence collected", "-", "-"])
    t_ev = Table(ev_rows, colWidths=[40, 120, 200, 120])
    t_ev.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
    ]))
    story.append(t_ev)
    story.append(Spacer(1, 10))

    # 4. MITRE ATT&CK Mapping
    story.append(Paragraph("4. MITRE ATT&CK Mapping", styles["Heading2"]))
    mitre_rows = [["Technique ID", "Name", "Tactic", "Method"]]
    for m in report["mitre_mapping"]:
        mitre_rows.append([
            str(m.get("technique_id") or "-"),
            str(m.get("technique_name") or "-"),
            str(m.get("tactic") or "-"),
            str(m.get("mapping_method") or "-"),
        ])
    if len(mitre_rows) == 1:
        mitre_rows.append(["-", "No MITRE mappings recorded", "-", "-"])
    t_mitre = Table(mitre_rows, colWidths=[90, 170, 120, 100])
    t_mitre.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
    ]))
    story.append(t_mitre)
    story.append(Spacer(1, 10))

    # 5. Investigation Findings & Containment Actions
    story.append(Paragraph("5. Investigation Findings & Containment", styles["Heading2"]))
    story.append(Paragraph(
        f"SHAP Explanations: {len(findings['shap_explanations'])} | Threat Intel Records: {len(findings['threat_intelligence'])} | Behavioural Deviations: {len(findings['behavioural_deviations'])}",
        styles["Normal"],
    ))
    for note in findings["analyst_notes"][:10]:
        story.append(Paragraph(f"- Note ({note.get('author_username', 'analyst')}): {note.get('note', '')}", styles["Normal"]))
    if report["containment_actions"]:
        for ca in report["containment_actions"][:10]:
            story.append(Paragraph(f"- Containment [{ca.get('event_type')}]: {ca.get('description')}", styles["Normal"]))
    story.append(Spacer(1, 10))

    # 6. Timeline
    story.append(Paragraph("6. Event Timeline", styles["Heading2"]))
    tl_rows = [["Timestamp", "Event Type", "Actor", "Description"]]
    for tl in report["timeline"][:20]:
        tl_rows.append([
            str(tl.get("created_at") or "-")[:19],
            str(tl.get("event_type") or "-"),
            str(tl.get("actor_username") or "-"),
            str(tl.get("description") or "-")[:60],
        ])
    if len(tl_rows) == 1:
        tl_rows.append(["-", "No timeline events", "-", "-"])
    t_tl = Table(tl_rows, colWidths=[110, 100, 80, 190])
    t_tl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
    ]))
    story.append(t_tl)
    story.append(Spacer(1, 10))

    # 7. Resolution
    story.append(Paragraph("7. Resolution", styles["Heading2"]))
    story.append(Paragraph(f"Final Status: {resolution.get('status') or '-'}", styles["Normal"]))
    story.append(Paragraph(f"Resolution Reason: {resolution.get('resolution_reason') or 'N/A'}", styles["Normal"]))
    story.append(Paragraph(f"Resolution Summary: {resolution.get('resolution_summary') or 'Pending'}", styles["Normal"]))
    story.append(Paragraph(f"Closed At: {resolution.get('closed_at') or 'Open'}", styles["Normal"]))

    doc.build(story)
    return file_path
