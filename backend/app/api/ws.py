"""WebSocket broadcast manager for live monitoring samples and alerts."""

from __future__ import annotations

import asyncio
import json
from typing import Any

from starlette.websockets import WebSocket


class LiveBroadcastManager:
    """Tracks active WebSocket clients and SSE queues with bounded backpressure."""

    def __init__(self) -> None:
        self._ws_clients: set[WebSocket] = set()
        self._sse_queues: set[asyncio.Queue[dict[str, Any]]] = set()

    async def connect_ws(self, ws: WebSocket) -> None:
        await ws.accept()
        self._ws_clients.add(ws)

    def disconnect_ws(self, ws: WebSocket) -> None:
        self._ws_clients.discard(ws)

    def register_sse(self) -> asyncio.Queue[dict[str, Any]]:
        q: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=50)
        self._sse_queues.add(q)
        return q

    def unregister_sse(self, q: asyncio.Queue[dict[str, Any]]) -> None:
        self._sse_queues.discard(q)

    async def broadcast(self, event_type: str, data: Any) -> None:
        payload = {"type": event_type, "data": data}
        text = json.dumps(payload, default=str)

        dead: list[WebSocket] = []
        for ws in list(self._ws_clients):
            try:
                await ws.send_text(text)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self._ws_clients.discard(ws)

        for q in list(self._sse_queues):
            if q.full():
                try:
                    q.get_nowait()
                except asyncio.QueueEmpty:
                    pass
            try:
                q.put_nowait(payload)
            except asyncio.QueueFull:
                pass
