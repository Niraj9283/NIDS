"""Typed WebSocket event publishers for monitoring, alerts, and dashboard."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict

from backend.app.websocket.manager import ws_manager


async def publish_monitoring_event(event_type: str, data: Dict[str, Any]) -> None:
    await ws_manager.broadcast(
        "monitoring",
        {
            "channel": "monitoring",
            "event": event_type,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "data": data,
        },
    )


async def publish_alert_event(alert_data: Dict[str, Any]) -> None:
    await ws_manager.broadcast(
        "alerts",
        {
            "channel": "alerts",
            "event": "new_alert",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "data": alert_data,
        },
    )


async def publish_dashboard_event(summary_data: Dict[str, Any]) -> None:
    await ws_manager.broadcast(
        "dashboard",
        {
            "channel": "dashboard",
            "event": "dashboard_update",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "data": summary_data,
        },
    )
