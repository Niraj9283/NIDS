"""SentinelX FastAPI main application entrypoint, routers, WebSockets, and lifecycle hooks."""

from __future__ import annotations

import json
import logging
from logging.handlers import RotatingFileHandler
import time
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from backend.app.config import get_settings
from backend.app.database import connection
from backend.app.database.connection import init_db
from backend.app.dependencies import authenticate_websocket
from backend.app.middleware.rate_limit import RateLimitMiddleware
from backend.app.middleware.security import SecurityHeadersMiddleware
from backend.app.routes import (
    alerts,
    analytics,
    auth,
    behaviour,
    campaigns,
    dashboard,
    datasets,
    detection,
    incidents,
    models,
    monitoring,
    prevention,
    reports,
    settings as settings_route,
    system,
    threat_intelligence,
    unknown_threats,
)
from backend.app.observability import record_api_latency_ms, redact_sensitive_text, request_id_var
from backend.app.services.model_manager import model_manager
from backend.app.websocket.manager import ws_manager

class StructuredJsonFormatter(logging.Formatter):
    """Formats log records as single-line structured JSON for SOC log aggregation."""

    def format(self, record: logging.LogRecord) -> str:
        ctx = getattr(record, "context", None)
        payload = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "severity": record.levelname,
            "level": record.levelname,
            "component": record.name,
            "logger": record.name,
            "error_category": getattr(record, "error_category", "APPLICATION" if record.levelno >= logging.ERROR else "OPERATIONAL"),
            "request_id": request_id_var.get(),
            "message": redact_sensitive_text(record.getMessage()),
        }
        if isinstance(ctx, dict):
            safe_ctx = {
                k: ("[REDACTED]" if any(s in str(k).lower() for s in ("password", "token", "secret", "key")) else v)
                for k, v in ctx.items()
            }
            payload["context"] = safe_ctx
        if record.exc_info:
            payload["exception"] = redact_sensitive_text(self.formatException(record.exc_info))
        return json.dumps(payload, default=str)


def _configure_logging() -> None:
    cfg = get_settings()
    root = logging.getLogger()
    log_dir = Path(cfg.LOG_DIR)
    log_dir.mkdir(parents=True, exist_ok=True)
    if not root.handlers:
        stream_handler = logging.StreamHandler()
        stream_handler.setFormatter(StructuredJsonFormatter())
        root.addHandler(stream_handler)
    else:
        for h in root.handlers:
            h.setFormatter(StructuredJsonFormatter())
    if not any(isinstance(h, RotatingFileHandler) for h in root.handlers):
        file_handler = RotatingFileHandler(
            log_dir / "sentinelx.log",
            maxBytes=cfg.LOG_MAX_BYTES,
            backupCount=cfg.LOG_BACKUP_COUNT,
            encoding="utf-8",
        )
        file_handler.setFormatter(StructuredJsonFormatter())
        root.addHandler(file_handler)
    level = getattr(logging, cfg.LOG_LEVEL.upper(), logging.INFO)
    root.setLevel(level)


_configure_logging()
logger = logging.getLogger("sentinelx")


@asynccontextmanager
async def lifespan(app: FastAPI):
    cfg = get_settings()
    init_db()
    avail = model_manager.load_all()
    logger.info(
        "SentinelX started (env=%s, auth_required=%s). Model availability: %s",
        cfg.APP_ENV,
        cfg.AUTH_REQUIRED,
        avail,
    )
    yield
    if monitoring.monitor_controller.status in {"RUNNING", "PAUSED"}:
        await monitoring.monitor_controller.stop()
    try:
        from backend.app.database.connection import engine

        engine.dispose()
    except Exception as exc:
        logger.warning("Database engine dispose warning on shutdown: %s", exc)
    logger.info("SentinelX shutdown complete.")


def create_app() -> FastAPI:
    cfg = get_settings()
    app = FastAPI(
        title="SentinelX API",
        description="Advanced AI-Powered Network Intrusion Detection and Prevention System",
        version="1.0.0",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_origins_list,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(RateLimitMiddleware)

    @app.middleware("http")
    async def request_observability_middleware(request: Request, call_next):
        req_id = request.headers.get("X-Request-ID") or uuid.uuid4().hex[:12]
        token = request_id_var.set(req_id)
        t0 = time.perf_counter()
        try:
            response = await call_next(request)
        finally:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            record_api_latency_ms(elapsed_ms)
            request_id_var.reset(token)
        response.headers["X-Request-ID"] = req_id
        return response

    # REST routers
    app.include_router(auth.router)
    app.include_router(dashboard.router)
    app.include_router(monitoring.router)
    app.include_router(detection.router)
    app.include_router(alerts.router)
    app.include_router(incidents.router)
    app.include_router(analytics.router)
    app.include_router(reports.router)
    app.include_router(models.router)
    app.include_router(prevention.router)
    app.include_router(settings_route.router)
    app.include_router(datasets.router)
    app.include_router(behaviour.router)
    app.include_router(campaigns.router)
    app.include_router(threat_intelligence.router)
    app.include_router(unknown_threats.router)
    app.include_router(system.router)

    @app.get("/api/health", tags=["Health"])
    def health_check():
        return {
            "status": "ok",
            "service": cfg.APP_NAME,
            "models_loaded": model_manager.availability(),
            "monitoring_status": monitoring.monitor_controller.status,
        }

    async def _ws_loop(channel: str, websocket: WebSocket) -> None:
        db = connection.SessionLocal()
        try:
            user = authenticate_websocket(websocket, db)
        finally:
            db.close()

        if user is None:
            await websocket.close(code=4401, reason="Authentication required")
            return

        await ws_manager.connect(channel, websocket)
        try:
            await websocket.send_json({"channel": channel, "event": "connected", "user": user.username})
            while True:
                # Keep socket open and echo client pings
                msg = await websocket.receive_text()
                if msg == "ping":
                    await websocket.send_json({"channel": channel, "event": "pong"})
        except WebSocketDisconnect:
            ws_manager.disconnect(channel, websocket)
        except Exception as exc:
            logger.warning("WebSocket loop closed with error on channel=%s: %s", channel, exc)
            ws_manager.disconnect(channel, websocket)

    @app.websocket("/ws/monitoring")
    async def ws_monitoring(websocket: WebSocket):
        await _ws_loop("monitoring", websocket)

    @app.websocket("/ws/alerts")
    async def ws_alerts(websocket: WebSocket):
        await _ws_loop("alerts", websocket)

    @app.websocket("/ws/dashboard")
    async def ws_dashboard(websocket: WebSocket):
        await _ws_loop("dashboard", websocket)

    # Serve compiled Vite SPA when bundled (e.g., unified container deployment on Vercel)
    frontend_dir = Path(__file__).resolve().parents[2] / "frontend_dist"
    if frontend_dir.is_dir() and (frontend_dir / "index.html").is_file():
        assets_dir = frontend_dir / "assets"
        if assets_dir.is_dir():
            app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="spa-assets")

        frontend_root = frontend_dir.resolve()
        index_file = frontend_root / "index.html"

        @app.get("/{full_path:path}", include_in_schema=False)
        async def serve_spa(full_path: str):
            if full_path.startswith("api/") or full_path == "api" or full_path.startswith("ws/"):
                raise HTTPException(status_code=404, detail="Not found")
            if full_path:
                candidate = (frontend_root / full_path).resolve()
                if candidate.is_relative_to(frontend_root) and candidate.is_file():
                    return FileResponse(str(candidate))
            return FileResponse(str(index_file))

    return app


app = create_app()
