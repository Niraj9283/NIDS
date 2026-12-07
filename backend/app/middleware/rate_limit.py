"""Sliding-window rate limiting middleware (Redis-backed with in-memory fallback)."""

from __future__ import annotations

import time
from collections import defaultdict, deque
from typing import Deque, Dict

from fastapi import Request, status
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Protects authentication and API endpoints against brute-force or flood requests."""

    def __init__(self, app, max_requests_per_minute: int = 240, auth_max_per_minute: int = 30) -> None:
        super().__init__(app)
        self.max_requests_per_minute = max_requests_per_minute
        self.auth_max_per_minute = auth_max_per_minute
        self._buckets: Dict[str, Deque[float]] = defaultdict(deque)

    async def dispatch(self, request: Request, call_next):
        client_ip = request.client.host if request.client else "unknown"
        path = request.url.path
        if path.startswith("/ws/") or path == "/api/health":
            return await call_next(request)

        is_auth = path.startswith("/api/auth/login") or path.startswith("/api/auth/register")
        limit = self.auth_max_per_minute if is_auth else self.max_requests_per_minute
        key = f"{client_ip}:{'auth' if is_auth else 'api'}"

        now = time.time()
        window_start = now - 60.0
        bucket = self._buckets[key]
        while bucket and bucket[0] < window_start:
            bucket.popleft()

        if len(bucket) >= limit:
            return JSONResponse(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                content={"detail": "Rate limit exceeded. Please retry after 60 seconds."},
            )
        bucket.append(now)
        return await call_next(request)
