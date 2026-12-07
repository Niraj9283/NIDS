"""Security report generation, listing, and secure file download routes."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from backend.app.config import get_settings
from backend.app.database import models, repositories, schemas
from backend.app.database.connection import get_db
from backend.app.dependencies import require_analyst_or_admin, require_any_authenticated
from backend.app.services.report_service import generate_csv_report, generate_pdf_report

router = APIRouter(prefix="/api/reports", tags=["Reports"])


@router.get("")
def list_reports(_user: models.User = Depends(require_any_authenticated)) -> Dict[str, Any]:
    settings = get_settings()
    reports_dir = Path(settings.REPORTS_DIR)
    reports_dir.mkdir(parents=True, exist_ok=True)
    files = sorted(
        [p for p in reports_dir.iterdir() if p.is_file() and p.suffix.lower() in {".pdf", ".csv"}],
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    return {
        "items": [
            {
                "filename": f.name,
                "format": f.suffix.lstrip(".").lower(),
                "size_bytes": f.stat().st_size,
                "created_at": datetime.fromtimestamp(f.stat().st_mtime, tz=timezone.utc).isoformat(),
                "download_url": f"/api/reports/download/{f.name}",
            }
            for f in files
        ]
    }


@router.post("/generate")
def create_report(
    payload: schemas.ReportGenerateRequest,
    user: models.User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    if payload.format == "csv" or payload.report_type == "intrusion_csv":
        out_path = generate_csv_report(
            db=db,
            severity=payload.severity,
            attack_category=payload.attack_category,
            source_ip=payload.source_ip,
            prediction=payload.prediction,
            days=payload.days,
        )
        fmt = "csv"
    else:
        out_path = generate_pdf_report(
            db=db,
            report_type=payload.report_type,
            days=payload.days,
        )
        fmt = "pdf"

    repositories.log_system_event(
        db,
        "INFO",
        "REPORTS",
        f"Generated {fmt.upper()} report: {out_path.name}",
        actor_user_id=user.id,
    )
    return {
        "filename": out_path.name,
        "format": fmt,
        "size_bytes": out_path.stat().st_size,
        "download_url": f"/api/reports/download/{out_path.name}",
    }


@router.get("/download/{filename}")
def download_report(
    filename: str,
    _user: models.User = Depends(require_any_authenticated),
):
    # Prevent path traversal strictly
    safe_name = Path(filename).name
    if safe_name != filename or ".." in filename:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid filename.")

    settings = get_settings()
    target = (Path(settings.REPORTS_DIR) / safe_name).resolve()
    reports_root = Path(settings.REPORTS_DIR).resolve()
    if not str(target).startswith(str(reports_root)) or not target.exists():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report file not found.")

    media_type = "application/pdf" if target.suffix.lower() == ".pdf" else "text/csv"
    return FileResponse(path=str(target), filename=safe_name, media_type=media_type)
