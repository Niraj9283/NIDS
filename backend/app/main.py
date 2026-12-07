"""SentinelX FastAPI main application entrypoint, routers, WebSockets, and lifecycle hooks."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from backend.app.config import get_settings
from backend.app.database.connection import init_db
from backend.app.middleware.rate_limit import RateLimitMiddleware
from backend.app.middleware.security import SecurityHeadersMiddleware
from backend.app.routes import (
    alerts,
    analytics,
    auth,
    behaviour,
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
)
from backend.app.services.model_manager import model_manager
from backend.app.websocket.manager import ws_manager

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
)
logger = logging.getLogger("sentinelx")


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    avail = model_manager.load_all()
    logger.info("SentinelX started. Model availability: %s", avail)
    yield
    if monitoring.monitor_controller.status == "RUNNING":
        await monitoring.monitor_controller.stop()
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
    app.include_router(threat_intelligence.router)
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
        await ws_manager.connect(channel, websocket)
        try:
            await websocket.send_json({"channel": channel, "event": "connected"})
            while True:
                # Keep socket open and echo client pings
                msg = await websocket.receive_text()
                if msg == "ping":
                    await websocket.send_json({"channel": channel, "event": "pong"})
        except WebSocketDisconnect:
            ws_manager.disconnect(channel, websocket)
        except Exception:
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
