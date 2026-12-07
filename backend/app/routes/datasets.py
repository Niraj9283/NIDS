"""Dataset management, upload, profiling, and dataset audit report routes."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

import numpy as np
import pandas as pd
from fastapi import APIRouter, Depends, File, HTTPException, UploadFile, status
from sqlalchemy import desc
from sqlalchemy.orm import Session

from ai_engine.preprocessing.clean_data import deduplicate_columns
from backend.app.config import get_settings
from backend.app.database import models
from backend.app.database.connection import get_db
from backend.app.dependencies import require_analyst_or_admin, require_any_authenticated
from backend.app.services.model_manager import model_manager

router = APIRouter(prefix="/api/datasets", tags=["Datasets"])


@router.get("")
def list_datasets(
    _user: models.User = Depends(require_any_authenticated),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    model_manager.load_all()
    db_datasets = (
        db.query(models.DatasetRecord)
        .order_by(desc(models.DatasetRecord.created_at))
        .limit(50)
        .all()
    )
    return {
        "builtin_profiles": model_manager.dataset_profile or {},
        "uploaded_datasets": [
            {
                "id": d.id,
                "name": d.name,
                "source_type": d.source_type,
                "file_size_bytes": d.file_size_bytes,
                "row_count": d.row_count,
                "column_count": d.column_count,
                "created_at": d.created_at.isoformat() if d.created_at else None,
            }
            for d in db_datasets
        ],
    }


@router.post("/upload", status_code=status.HTTP_201_CREATED)
async def upload_dataset(
    file: UploadFile = File(...),
    user: models.User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    if not file.filename or not file.filename.lower().endswith(".csv"):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Only .csv dataset files are supported.")

    raw_bytes = await file.read()
    max_bytes = 50 * 1024 * 1024  # 50 MB upload cap for interactive UI
    if len(raw_bytes) > max_bytes:
        raise HTTPException(status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, detail="Dataset exceeds 50 MB UI upload limit.")

    settings = get_settings()
    upload_dir = Path(settings.DATASET_RAW_DIR) / "uploads"
    upload_dir.mkdir(parents=True, exist_ok=True)
    safe_name = Path(file.filename).name
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    dest_path = upload_dir / f"{ts}_{safe_name}"
    dest_path.write_bytes(raw_bytes)

    try:
        try:
            df = pd.read_csv(dest_path, low_memory=False)
        except UnicodeDecodeError:
            df = pd.read_csv(dest_path, encoding="latin1", low_memory=False)
    except Exception as exc:
        dest_path.unlink(missing_ok=True)
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"Failed parsing CSV: {exc}") from exc

    df, dropped_dups = deduplicate_columns(df)
    num_df = df.select_dtypes(include=[np.number])
    missing_cnt = int(df.isna().sum().sum())
    inf_cnt = int(np.isinf(num_df.to_numpy(dtype=np.float64, copy=False)).sum()) if not num_df.empty else 0
    dup_rows = int(df.duplicated().sum())

    label_col = next((c for c in df.columns if c.lower() in {"label", "attack_cat"}), None)
    class_dist = {str(k): int(v) for k, v in df[label_col].value_counts(dropna=False).items()} if label_col else {}

    warnings = []
    if missing_cnt > 0:
        warnings.append(f"Contains {missing_cnt} missing values.")
    if inf_cnt > 0:
        warnings.append(f"Contains {inf_cnt} infinite values.")
    if dup_rows > 0:
        warnings.append(f"Contains {dup_rows} duplicate rows (potential leakage risk if not deduplicated before split).")
    if dropped_dups:
        warnings.append(f"Dropped duplicate column(s): {dropped_dups}")

    ds_rec = models.DatasetRecord(
        name=safe_name,
        source_type="UPLOADED",
        file_path=str(dest_path),
        file_size_bytes=len(raw_bytes),
        row_count=len(df),
        column_count=len(df.columns),
        uploaded_by_id=user.id,
    )
    db.add(ds_rec)
    db.flush()

    prof_rec = models.DatasetProfileRecord(
        dataset_id=ds_rec.id,
        missing_values=missing_cnt,
        infinite_values=inf_cnt,
        duplicate_rows=dup_rows,
        class_distribution_json=class_dist,
        warnings_json=warnings,
        profile_json={
            "columns": list(df.columns),
            "dtypes": {c: str(t) for c, t in df.dtypes.items()},
            "label_column": label_col,
        },
    )
    db.add(prof_rec)
    db.commit()
    db.refresh(ds_rec)

    return {
        "id": ds_rec.id,
        "name": ds_rec.name,
        "row_count": ds_rec.row_count,
        "column_count": ds_rec.column_count,
        "missing_values": missing_cnt,
        "infinite_values": inf_cnt,
        "duplicate_rows": dup_rows,
        "class_distribution": class_dist,
        "warnings": warnings,
    }


@router.get("/{dataset_id}/profile")
def get_dataset_profile(
    dataset_id: int,
    _user: models.User = Depends(require_any_authenticated),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    ds = db.query(models.DatasetRecord).filter(models.DatasetRecord.id == dataset_id).first()
    if ds is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Dataset not found.")
    prof = (
        db.query(models.DatasetProfileRecord)
        .filter(models.DatasetProfileRecord.dataset_id == ds.id)
        .order_by(desc(models.DatasetProfileRecord.id))
        .first()
    )
    return {
        "dataset": {
            "id": ds.id,
            "name": ds.name,
            "file_size_bytes": ds.file_size_bytes,
            "row_count": ds.row_count,
            "column_count": ds.column_count,
            "created_at": ds.created_at.isoformat() if ds.created_at else None,
        },
        "profile": {
            "missing_values": prof.missing_values if prof else 0,
            "infinite_values": prof.infinite_values if prof else 0,
            "duplicate_rows": prof.duplicate_rows if prof else 0,
            "class_distribution": prof.class_distribution_json if prof else {},
            "warnings": prof.warnings_json if prof else [],
            "schema": prof.profile_json if prof else {},
        },
    }


@router.get("/{dataset_id}/report")
def download_dataset_audit_report(
    dataset_id: int,
    _user: models.User = Depends(require_any_authenticated),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    return get_dataset_profile(dataset_id, _user, db)
