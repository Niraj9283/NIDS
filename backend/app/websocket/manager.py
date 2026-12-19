"""Channel-based WebSocket connection manager."""

from __future__ import annotations

import logging
from collections import defaultdict
from typing import Any, Dict, Set

from fastapi import WebSocket

logger = logging.getLogger(__name__)


class WebSocketManager:
    """Tracks active WebSocket clients per channel ('monitoring', 'alerts', 'dashboard')."""

    def __init__(self) -> None:
        self._channels: Dict[str, Set[WebSocket]] = defaultdict(set)

    async def connect(self, channel: str, websocket: WebSocket) -> None:
        await websocket.accept()
        self._channels[channel].add(websocket)

    def disconnect(self, channel: str, websocket: WebSocket) -> None:
        self._channels[channel].discard(websocket)

    async def broadcast(self, channel: str, payload: Dict[str, Any]) -> None:
        dead: list[WebSocket] = []
        for ws in list(self._channels[channel]):
            try:
                await ws.send_json(payload)
            except Exception as exc:
                logger.warning("Dropping dead WebSocket on channel=%s: %s", channel, exc)
                dead.append(ws)
        for ws in dead:
            self._channels[channel].discard(ws)

    def active_count(self, channel: str | None = None) -> int:
        if channel:
            return len(self._channels[channel])
        return sum(len(s) for s in self._channels.values())


ws_manager = WebSocketManager()
