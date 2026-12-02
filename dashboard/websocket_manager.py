"""Bounded, nonblocking telemetry fan-out for the dashboard."""

from __future__ import annotations

import asyncio
import json
import time
from typing import Any

from fastapi import WebSocket


class WebSocketManager:
    def __init__(self, max_queue_per_client: int = 8) -> None:
        self.max_queue_per_client = max_queue_per_client
        self._connections: dict[WebSocket, asyncio.Queue[str]] = {}
        self._last_broadcast = float("-inf")

    async def connect(self, websocket: WebSocket) -> asyncio.Queue[str]:
        await websocket.accept()
        queue: asyncio.Queue[str] = asyncio.Queue(maxsize=self.max_queue_per_client)
        self._connections[websocket] = queue
        return queue

    async def disconnect(self, websocket: WebSocket) -> None:
        self._connections.pop(websocket, None)

    async def broadcast(self, payload: dict[str, Any], target_hz: float = 2.0) -> int:
        now = time.monotonic()
        if (now - self._last_broadcast) < 1 / max(target_hz, 0.2) and payload.get(
            "event_type"
        ) not in {"guardian_state_changed", "recovery_event", "simulation_update"}:
            return 0
        if not self._connections:
            return 0
        self._last_broadcast = now
        message = json.dumps(payload, default=str)
        for queue in self._connections.values():
            if queue.full():
                queue.get_nowait()
            queue.put_nowait(message)
        return len(self._connections)

    @property
    def client_count(self) -> int:
        return len(self._connections)
