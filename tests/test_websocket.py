"""Dedicated WebSocket channel and pause/resume monitoring control tests."""

from __future__ import annotations

import pytest
from starlette.websockets import WebSocketDisconnect


def test_all_three_websocket_channels_and_monitoring_pause_resume(client, super_admin_headers):
    headers = super_admin_headers
    token = headers["Authorization"].split(" ", 1)[1]

    # Unauthenticated WebSocket connections must be rejected when AUTH_REQUIRED=true
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/ws/monitoring"):
            pass

    for channel in ("monitoring", "alerts", "dashboard"):
        with client.websocket_connect(f"/ws/{channel}?token={token}") as ws:
            hello = ws.receive_json()
            assert hello["channel"] == channel
            assert hello["event"] == "connected"
            assert hello["user"] == "superadmin"
            ws.send_text("ping")
            assert ws.receive_json()["event"] == "pong"

    # Pause/resume sample monitoring lifecycle
    st = client.post(
        "/api/monitoring/start",
        json={"interface": "SAMPLE_DATASET_REPLAY", "use_sample_mode": True},
        headers=headers,
    )
    assert st.status_code == 200
    assert st.json()["status"] == "RUNNING"

    pa = client.post("/api/monitoring/pause", headers=headers)
    assert pa.status_code == 200
    assert pa.json()["status"] == "PAUSED"

    re = client.post("/api/monitoring/resume", headers=headers)
    assert re.status_code == 200
    assert re.json()["status"] == "RUNNING"

    sp = client.post("/api/monitoring/stop", headers=headers)
    assert sp.status_code == 200
    assert sp.json()["status"] == "STOPPED"
    assert client.get("/api/monitoring/statistics", headers=headers).status_code == 200
    assert client.get("/api/monitoring/flows", headers=headers).status_code == 200
