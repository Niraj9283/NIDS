"""Downloadable PDF and CSV security report generation backed strictly by database records."""

from __future__ import annotations

import csv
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
