"""Central Attack Campaign Correlation & Temporal Network Graph Service."""

from __future__ import annotations

import ipaddress
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import desc
from sqlalchemy.orm import Session

from backend.app.database import models
from backend.app.services.detection_service import behaviour_analyzer


def _subnet24(ip_str: str) -> str:
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip())
        if ip_obj.version == 4:
            parts = str(ip_obj).split(".")
            return ".".join(parts[:3]) + ".0/24"
        return str(ip_obj)
    except ValueError:
        return ip_str


def _is_recon(attack_cat: str, log: models.IntrusionLog) -> bool:
    cat = (attack_cat or "").lower()
    return "portscan" in cat or "recon" in cat or "scan" in cat or log.risk_score >= 30 and "port" in str(log.explanation_json).lower()


def _is_auth_attack(attack_cat: str) -> bool:
    cat = (attack_cat or "").lower()
    return "patator" in cat or "brute" in cat or "ssh" in cat or "ftp" in cat or "auth" in cat


def correlate_attack_campaigns(db: Session, window_minutes: int = 120) -> Dict[str, Any]:
    """Correlate multi-source/multi-stage evidence into coordinated attack campaigns.

    Requires corroborating multi-event evidence; never treats a single coincidental event
    as a complete attack campaign.
    """
    cutoff = datetime.now(timezone.utc) - timedelta(minutes=window_minutes)
    logs = (
        db.query(models.IntrusionLog)
        .filter(models.IntrusionLog.detected_at >= cutoff, models.IntrusionLog.prediction != "Benign")
        .order_by(models.IntrusionLog.detected_at.asc())
        .limit(1000)
        .all()
    )
    if len(logs) < 2:
        return {"window_minutes": window_minutes, "total_campaigns": 0, "campaigns": []}

    incidents = (
        db.query(models.Incident)
        .filter(models.Incident.updated_at >= cutoff)
        .all()
    )
    ti_records = (
        db.query(models.ThreatIntelligenceRecord)
        .filter(models.ThreatIntelligenceRecord.is_malicious == True)  # noqa: E712
        .all()
    )
    malicious_ti_ips = {r.ip_address for r in ti_records}
    inc_by_ip = defaultdict(list)
    for inc in incidents:
        inc_by_ip[inc.primary_source_ip].append(inc.incident_code)

    by_src: Dict[str, List[models.IntrusionLog]] = defaultdict(list)
    by_dst: Dict[str, List[models.IntrusionLog]] = defaultdict(list)
    by_subnet: Dict[str, List[models.IntrusionLog]] = defaultdict(list)

    for lg in logs:
        by_src[lg.source_ip].append(lg)
        by_dst[lg.destination_ip].append(lg)
        by_subnet[_subnet24(lg.destination_ip)].append(lg)

    campaigns: List[Dict[str, Any]] = []

    def _build_campaign(
        camp_id: str,
        pattern: str,
        title: str,
        src_logs: List[models.IntrusionLog],
        stages: List[str],
        evidence: List[str],
    ) -> Dict[str, Any]:
        hosts = sorted({l.source_ip for l in src_logs} | {l.destination_ip for l in src_logs})
        max_risk = max((l.risk_score for l in src_logs), default=0)
        ti_hits = [ip for ip in hosts if ip in malicious_ti_ips]
        rel_incs = sorted({code for ip in hosts for code in inc_by_ip.get(ip, [])})
        beh_flags = []
        for ip in {l.source_ip for l in src_logs}:
            beh_flags.extend(behaviour_analyzer.host_summary(ip, window_key="5m").get("deviation_flags", []))

        score = min(100, int(max_risk * 0.65 + min(20, len(src_logs) * 3) + (10 if ti_hits else 0) + (5 if beh_flags else 0)))
        return {
            "campaign_id": camp_id,
            "pattern": pattern,
            "title": title,
            "campaign_risk_score": score,
            "related_hosts": hosts,
            "source_ips": sorted({l.source_ip for l in src_logs}),
            "destination_ips": sorted({l.destination_ip for l in src_logs}),
            "attack_progression": stages,
            "event_count": len(src_logs),
            "related_incidents": rel_incs,
            "threat_intel_matches": ti_hits,
            "behavioural_evidence": beh_flags[:5],
            "evidence_relationships": evidence,
            "first_seen": src_logs[0].detected_at.isoformat() if src_logs[0].detected_at else None,
            "last_seen": src_logs[-1].detected_at.isoformat() if src_logs[-1].detected_at else None,
            "event_sequence": [
                {
                    "id": l.id,
                    "source_ip": l.source_ip,
                    "destination_ip": l.destination_ip,
                    "destination_port": l.destination_port,
                    "protocol": l.protocol,
                    "attack_category": l.attack_category,
                    "risk_score": l.risk_score,
                    "timestamp": l.detected_at.isoformat() if l.detected_at else None,
                }
                for l in src_logs[:25]
            ],
        }

    # 1. Per-source patterns: RECON_THEN_EXPLOIT, REPEATED_AUTH_ATTACK, MULTI_DESTINATION_FANOUT
    for src_ip, s_logs in by_src.items():
        if len(s_logs) < 2:
            continue
        recon_idx = [i for i, l in enumerate(s_logs) if _is_recon(l.attack_category, l)]
        exploit_idx = [i for i, l in enumerate(s_logs) if not _is_recon(l.attack_category, l)]
        if recon_idx and exploit_idx and min(recon_idx) < max(exploit_idx):
            campaigns.append(
                _build_campaign(
                    f"CAMP-RECON-{src_ip}",
                    "RECON_THEN_EXPLOIT",
                    f"Reconnaissance Followed by Exploitation from {src_ip}",
                    s_logs,
                    ["Reconnaissance", "Exploitation / Delivery"],
                    [f"Recon event #{s_logs[min(recon_idx)].id} preceded exploit #{s_logs[max(exploit_idx)].id}"],
                )
            )
            continue

        auth_logs = [l for l in s_logs if _is_auth_attack(l.attack_category)]
        if len(auth_logs) >= 3:
            campaigns.append(
                _build_campaign(
                    f"CAMP-AUTH-{src_ip}",
                    "REPEATED_AUTH_ATTACK",
                    f"Repeated Authentication / Brute-Force Activity from {src_ip}",
                    auth_logs,
                    ["Credential Access", "Repeated Brute Force"],
                    [f"{len(auth_logs)} authentication attack flows observed from {src_ip}"],
                )
            )
            continue

        unique_dsts = {l.destination_ip for l in s_logs}
        if len(unique_dsts) >= 3:
            campaigns.append(
                _build_campaign(
                    f"CAMP-FANOUT-{src_ip}",
                    "MULTI_DESTINATION_FANOUT",
                    f"Multi-Destination Coordinated Activity from {src_ip}",
                    s_logs,
                    ["Lateral / Multi-Target Probing"],
                    [f"Single source {src_ip} targeted {len(unique_dsts)} distinct destinations"],
                )
            )

    # 2. INBOUND_THEN_SUSPICIOUS_OUTBOUND: host X attacked inbound, then X initiates suspicious outbound
    for host_ip, inbound_logs in by_dst.items():
        outbound_logs = by_src.get(host_ip, [])
        if not inbound_logs or not outbound_logs:
            continue
        t_in = inbound_logs[0].detected_at
        later_out = [l for l in outbound_logs if l.detected_at and t_in and l.detected_at >= t_in]
        if later_out:
            combined = sorted(inbound_logs + later_out, key=lambda x: x.detected_at or datetime.min.replace(tzinfo=timezone.utc))
            campaigns.append(
                _build_campaign(
                    f"CAMP-PIVOT-{host_ip}",
                    "INBOUND_THEN_SUSPICIOUS_OUTBOUND",
                    f"Inbound Attack Followed by Suspicious Outbound from {host_ip}",
                    combined,
                    ["Initial Inbound Compromise", "Suspicious Outbound / C2"],
                    [f"Host {host_ip} received {len(inbound_logs)} inbound attack(s) then initiated {len(later_out)} suspicious outbound flow(s)"],
                )
            )

    # 3. SUBNET_SCAN_SWEEP: coordinated scanning across >= 3 targets in a /24 subnet
    for subnet, sub_logs in by_subnet.items():
        scan_logs = [l for l in sub_logs if _is_recon(l.attack_category, l)]
        targets = {l.destination_ip for l in scan_logs}
        if len(targets) >= 3 and len(scan_logs) >= 3:
            campaigns.append(
                _build_campaign(
                    f"CAMP-SUBNET-{subnet}",
                    "SUBNET_SCAN_SWEEP",
                    f"Coordinated Subnet Scan Across {subnet}",
                    scan_logs,
                    ["Network Discovery / Subnet Sweep"],
                    [f"{len(scan_logs)} scan events across {len(targets)} hosts in {subnet}"],
                )
            )

    campaigns.sort(key=lambda c: c["campaign_risk_score"], reverse=True)
    return {"window_minutes": window_minutes, "total_campaigns": len(campaigns), "campaigns": campaigns}


def build_temporal_network_graph(
    db: Session,
    window_minutes: int = 120,
    incident_id: Optional[int] = None,
) -> Dict[str, Any]:
    """Build a temporal entity relationship graph (Hosts, IPs, Services, Incidents, Threat Clusters)."""
    cutoff = datetime.now(timezone.utc) - timedelta(minutes=window_minutes)

    logs_q = db.query(models.IntrusionLog).filter(models.IntrusionLog.detected_at >= cutoff)
    if incident_id is not None:
        inc = db.query(models.Incident).filter(models.Incident.id == incident_id).first()
        if inc is not None:
            logs_q = logs_q.filter(
                (models.IntrusionLog.source_ip == inc.primary_source_ip)
                | (models.IntrusionLog.destination_ip == inc.primary_source_ip)
            )
    logs = logs_q.order_by(desc(models.IntrusionLog.detected_at)).limit(250).all()

    nodes: Dict[str, Dict[str, Any]] = {}
    edges: List[Dict[str, Any]] = []

    def _ensure_node(nid: str, label: str, ntype: str, suspicious: bool = False, risk: int = 0) -> None:
        if nid not in nodes:
            nodes[nid] = {
                "id": nid,
                "label": label,
                "type": ntype,
                "suspicious": suspicious,
                "risk_score": risk,
            }
        else:
            nodes[nid]["suspicious"] = nodes[nid]["suspicious"] or suspicious
            nodes[nid]["risk_score"] = max(int(nodes[nid]["risk_score"]), risk)

    for l in logs:
        is_susp = l.prediction != "Benign"
        src_id = f"ip:{l.source_ip}"
        dst_id = f"ip:{l.destination_ip}"
        svc_id = f"svc:{l.protocol}:{l.destination_port}"
        _ensure_node(src_id, l.source_ip, "HOST", suspicious=is_susp, risk=l.risk_score)
        _ensure_node(dst_id, l.destination_ip, "IP", suspicious=False, risk=0)
        _ensure_node(svc_id, f"{l.protocol}/{l.destination_port}", "SERVICE", suspicious=is_susp, risk=l.risk_score)

        ts_str = l.detected_at.isoformat() if l.detected_at else None
        edges.append(
            {
                "source": src_id,
                "target": dst_id,
                "type": "SUSPICIOUS_COMMUNICATION" if is_susp else "COMMUNICATION",
                "timestamp": ts_str,
                "evidence": f"{l.attack_category} (risk={l.risk_score}, proto={l.protocol}:{l.destination_port})",
            }
        )
        edges.append(
            {
                "source": dst_id,
                "target": svc_id,
                "type": "TEMPORAL_RELATIONSHIP",
                "timestamp": ts_str,
                "evidence": f"Service {l.protocol}/{l.destination_port} accessed",
            }
        )

    # Link Incidents & Threat Discovery Clusters
    inc_q = db.query(models.Incident).filter(models.Incident.updated_at >= cutoff)
    if incident_id is not None:
        inc_q = inc_q.filter(models.Incident.id == incident_id)
    for inc in inc_q.limit(20).all():
        inc_nid = f"inc:{inc.incident_code}"
        _ensure_node(inc_nid, inc.incident_code, "INCIDENT", suspicious=True, risk=inc.max_risk_score)
        src_nid = f"ip:{inc.primary_source_ip}"
        _ensure_node(src_nid, inc.primary_source_ip, "HOST", suspicious=True, risk=inc.max_risk_score)
        edges.append(
            {
                "source": inc_nid,
                "target": src_nid,
                "type": "SHARED_INDICATOR",
                "timestamp": inc.updated_at.isoformat() if inc.updated_at else None,
                "evidence": f"Incident {inc.incident_code}: {inc.title}",
            }
        )

    for clu in db.query(models.ThreatDiscoveryCluster).order_by(desc(models.ThreatDiscoveryCluster.id)).limit(15).all():
        clu_nid = f"clu:{clu.cluster_code}"
        _ensure_node(clu_nid, clu.cluster_code, "THREAT_CLUSTER", suspicious=True, risk=int(clu.novelty_score))
        for ip in (clu.unique_source_ips_json or [])[:5]:
            ip_nid = f"ip:{ip}"
            _ensure_node(ip_nid, ip, "HOST", suspicious=True, risk=int(clu.novelty_score))
            edges.append(
                {
                    "source": clu_nid,
                    "target": ip_nid,
                    "type": "SHARED_INDICATOR",
                    "timestamp": clu.last_observed_at.isoformat() if clu.last_observed_at else None,
                    "evidence": f"Cluster {clu.cluster_code} (novelty={clu.novelty_score})",
                }
            )

    return {
        "window_minutes": window_minutes,
        "node_count": len(nodes),
        "edge_count": len(edges),
        "nodes": list(nodes.values()),
        "edges": edges[:400],
    }
