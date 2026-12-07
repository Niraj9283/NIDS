"""Detection prediction, offline dataset CSV upload analysis, and intrusion log history."""

from __future__ import annotations

import io
from typing import Any, Dict, List, Optional

import pandas as pd
from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile, status
from sqlalchemy import desc
from sqlalchemy.orm import Session

from ai_engine.feature_extraction.network_features import CIC_FLOW_FEATURES
from ai_engine.preprocessing.clean_data import deduplicate_columns
from backend.app.database import models, repositories, schemas
from backend.app.database.connection import get_db
from backend.app.dependencies import require_analyst_or_admin, require_any_authenticated
from backend.app.services.detection_service import ModelUnavailableError, detection_service
from backend.app.websocket.events import publish_alert_event

router = APIRouter(prefix="/api/detection", tags=["Detection"])


@router.post("/predict")
async def predict_flow(
    payload: schemas.FlowPredictRequest,
    _user: models.User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    try:
        result = detection_service.predict_and_persist(
            db=db,
            source_ip=payload.source_ip,
            destination_ip=payload.destination_ip,
            source_port=payload.source_port,
            destination_port=payload.destination_port,
            protocol=payload.protocol,
            features=payload.features,
            is_synthetic_sample=payload.is_synthetic_sample,
        )
    except ModelUnavailableError as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)) from exc

    if result.get("alert"):
        await publish_alert_event(result["alert"])
    return result


@router.post("/upload")
async def upload_csv_for_detection(
    file: UploadFile = File(...),
    max_rows: int = Query(default=100, ge=1, le=500),
    is_synthetic_sample: bool = Query(default=False),
    user: models.User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    if not file.filename or not file.filename.lower().endswith(".csv"):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Only .csv files are supported.")

    raw_bytes = await file.read()
    try:
        df = pd.read_csv(io.BytesIO(raw_bytes), nrows=max_rows)
    except UnicodeDecodeError:
        df = pd.read_csv(io.BytesIO(raw_bytes), encoding="latin1", nrows=max_rows)
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"Invalid CSV file: {exc}") from exc

    df, _ = deduplicate_columns(df)
    matched_features = [c for c in CIC_FLOW_FEATURES if c in df.columns]
    if len(matched_features) < 5:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="CSV does not match expected network flow schema (fewer than 5 recognized flow features).",
        )

    results: List[Dict[str, Any]] = []
    attack_summary: Dict[str, int] = {}
    for idx, row in df.iterrows():
        feat_dict = {}
        for col in matched_features:
            val = pd.to_numeric(row[col], errors="coerce")
            feat_dict[col] = 0.0 if pd.isna(val) or pd.api.types.is_bool(val) else float(val)
        src_ip = str(row.get("Src IP", row.get("source_ip", f"192.168.10.{(idx % 200) + 1}")))
        dst_ip = str(row.get("Dst IP", row.get("destination_ip", "10.0.0.10")))
        dst_port = int(feat_dict.get("Destination Port", 0))
        proto = str(row.get("Protocol", "TCP"))
        synthetic_flag = bool(row.get("is_synthetic_sample", is_synthetic_sample))

        try:
            res = detection_service.predict_and_persist(
                db=db,
                source_ip=src_ip,
                destination_ip=dst_ip,
                source_port=int(row.get("Src Port", 0) or 0),
                destination_port=dst_port,
                protocol=proto,
                features=feat_dict,
                is_synthetic_sample=synthetic_flag,
                persist_predictions=False,
            )
        except ModelUnavailableError as exc:
            raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)) from exc

        results.append(res)
        cat = res["attack_category"]
        attack_summary[cat] = attack_summary.get(cat, 0) + 1

    return {
        "filename": file.filename,
        "rows_analyzed": len(results),
        "matched_feature_count": len(matched_features),
        "attack_summary": attack_summary,
        "detections": results[:50],
    }


@router.get("/history")
def detection_history(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
    search: Optional[str] = None,
    severity: Optional[str] = None,
    attack_category: Optional[str] = None,
    prediction: Optional[str] = None,
    source_ip: Optional[str] = None,
    days: Optional[int] = Query(default=None, ge=1, le=365),
    sort_by: str = Query(default="detected_at"),
    sort_dir: str = Query(default="desc"),
    _user: models.User = Depends(require_any_authenticated),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    items, total = repositories.paginate_intrusion_logs(
        db=db,
        page=page,
        page_size=page_size,
        search=search,
        severity=severity,
        attack_category=attack_category,
        prediction=prediction,
        source_ip=source_ip,
        days=days,
        sort_by=sort_by,
        sort_dir=sort_dir,
    )
    return {
        "page": page,
        "page_size": page_size,
        "total": total,
        "items": [
            {
                "id": r.id,
                "flow_id": r.flow_id,
                "source_ip": r.source_ip,
                "destination_ip": r.destination_ip,
                "protocol": r.protocol,
                "destination_port": r.destination_port,
                "detection_category": r.detection_category,
                "prediction": r.prediction,
                "attack_category": r.attack_category,
                "confidence": r.confidence,
                "uncertainty": r.uncertainty,
                "anomaly_score": r.anomaly_score,
                "isolation_forest_score": r.isolation_forest_score,
                "risk_score": r.risk_score,
                "severity": r.severity,
                "recommended_action": r.recommended_action,
                "is_synthetic_sample": r.is_synthetic_sample,
                "explanation": r.explanation_json,
                "mitre_mappings": r.mitre_mappings_json,
                "detected_at": r.detected_at.isoformat() if r.detected_at else None,
            }
            for r in items
        ],
    }


@router.get("/unknown-threats")
def list_unknown_threats(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
    severity: Optional[str] = None,
    source_ip: Optional[str] = None,
    destination_ip: Optional[str] = None,
    protocol: Optional[str] = None,
    min_anomaly_score: float = Query(default=0.0, ge=0.0, le=1.0),
    _user: models.User = Depends(require_any_authenticated),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    q = db.query(models.IntrusionLog).filter(
        (models.IntrusionLog.detection_category == "SUSPICIOUS_UNKNOWN")
        | ((models.IntrusionLog.anomaly_score >= 0.5) & (models.IntrusionLog.prediction != "Benign"))
    )
    if severity:
        q = q.filter(models.IntrusionLog.severity == severity.upper())
    if source_ip:
        q = q.filter(models.IntrusionLog.source_ip == source_ip)
    if destination_ip:
        q = q.filter(models.IntrusionLog.destination_ip == destination_ip)
    if protocol:
        q = q.filter(models.IntrusionLog.protocol == protocol.upper())
    if min_anomaly_score > 0:
        q = q.filter(models.IntrusionLog.anomaly_score >= min_anomaly_score)

    total = q.count()
    items = (
        q.order_by(desc(models.IntrusionLog.detected_at))
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )
    return {
        "page": page,
        "page_size": page_size,
        "total": total,
        "items": [
            {
                "id": r.id,
                "flow_id": r.flow_id,
                "source_ip": r.source_ip,
                "destination_ip": r.destination_ip,
                "protocol": r.protocol,
                "destination_port": r.destination_port,
                "detection_category": r.detection_category,
                "prediction": r.prediction,
                "attack_category": r.attack_category,
                "confidence": r.confidence,
                "uncertainty": r.uncertainty,
                "anomaly_score": r.anomaly_score,
                "isolation_forest_score": r.isolation_forest_score,
                "risk_score": r.risk_score,
                "severity": r.severity,
                "recommended_action": r.recommended_action,
                "is_synthetic_sample": r.is_synthetic_sample,
                "explanation": r.explanation_json,
                "model_breakdown": r.model_breakdown_json,
                "mitre_mappings": r.mitre_mappings_json,
                "detected_at": r.detected_at.isoformat() if r.detected_at else None,
            }
            for r in items
        ],
    }


@router.get("/{detection_id}")
def get_detection_detail(
    detection_id: int,
    _user: models.User = Depends(require_any_authenticated),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    rec = db.query(models.IntrusionLog).filter(models.IntrusionLog.id == detection_id).first()
    if rec is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Detection record not found.")
    return {
        "id": rec.id,
        "flow_id": rec.flow_id,
        "source_ip": rec.source_ip,
        "destination_ip": rec.destination_ip,
        "protocol": rec.protocol,
        "destination_port": rec.destination_port,
        "detection_category": rec.detection_category,
        "prediction": rec.prediction,
        "attack_category": rec.attack_category,
        "confidence": rec.confidence,
        "uncertainty": rec.uncertainty,
        "anomaly_score": rec.anomaly_score,
        "isolation_forest_score": rec.isolation_forest_score,
        "risk_score": rec.risk_score,
        "severity": rec.severity,
        "recommended_action": rec.recommended_action,
        "is_synthetic_sample": rec.is_synthetic_sample,
        "explanation": rec.explanation_json,
        "model_breakdown": rec.model_breakdown_json,
        "mitre_mappings": rec.mitre_mappings_json,
        "detected_at": rec.detected_at.isoformat() if rec.detected_at else None,
    }
