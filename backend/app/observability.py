"""Structured observability helpers: request ID context, API latency tracking, and system history."""

from __future__ import annotations

from collections import deque
from contextvars import ContextVar
from datetime import datetime, timezone
from typing import Any, Deque, Dict, List
import re

request_id_var: ContextVar[str] = ContextVar("sentinelx_request_id", default="-")

_API_LATENCIES_MS: Deque[float] = deque(maxlen=250)
_SYSTEM_HISTORY: Deque[Dict[str, Any]] = deque(maxlen=120)

_SENSITIVE_PATTERN = re.compile(
    r"(password|passwd|secret|token|authorization|api_key|apikey)\s*[:=]\s*['\"]?[^'\"\s,}]+",
    re.IGNORECASE,
)


def redact_sensitive_text(text: str) -> str:
    """Redact credentials/tokens/secrets from structured log strings."""
    return _SENSITIVE_PATTERN.sub(lambda m: f"{m.group(1)}=[REDACTED]", text)


def record_api_latency_ms(latency_ms: float) -> None:
    _API_LATENCIES_MS.append(round(max(0.0, latency_ms), 3))


def get_api_latency_stats() -> Dict[str, float]:
    if not _API_LATENCIES_MS:
        return {"avg_ms": 0.0, "p95_ms": 0.0, "samples": 0}
    vals = sorted(_API_LATENCIES_MS)
    idx = min(len(vals) - 1, int(0.95 * (len(vals) - 1)))
    return {
        "avg_ms": round(sum(vals) / len(vals), 3),
        "p95_ms": round(vals[idx], 3),
        "samples": len(vals),
    }


def record_system_snapshot(snapshot: Dict[str, Any]) -> None:
    _SYSTEM_HISTORY.append(
        {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            **snapshot,
        }
    )


def get_system_history() -> List[Dict[str, Any]]:
    return list(_SYSTEM_HISTORY)
