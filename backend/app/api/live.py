"""Live updates (design: "A WebSocket at /ws/events pushes events from the real workflow").

Workflow and ingestion code publish events from worker threads into the EventBus; every
connected socket has a bounded queue on the server's event loop. Only real events are sent:
workflow started/finished, agent started/finished, alert created/processed, job completed.
Events carry ids and statuses, never addresses or evidence.

Authentication: the client connects, then sends {"token": "<access token>"} as its first
message within 5 seconds (tokens are not put in URLs, where proxies would log them). The
token, revocation list and account status are checked exactly as for HTTP requests.
If the socket drops, the frontend falls back to polling every 10 seconds (design).
"""

from __future__ import annotations

import asyncio
import json
import threading
from typing import Any

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from app.core.security import InvalidTokenError, decode_access_token
from app.models import RevokedToken, User

router = APIRouter()
QUEUE_SIZE = 200
AUTH_TIMEOUT_SECONDS = 5.0
HEARTBEAT_SECONDS = 25.0


class EventBus:
    def __init__(self) -> None:
        self._subscribers: set[tuple[asyncio.AbstractEventLoop, asyncio.Queue[dict[str, Any]]]] = set()
        self._lock = threading.Lock()
        self.dropped = 0

    def subscribe(self) -> tuple[asyncio.AbstractEventLoop, asyncio.Queue[dict[str, Any]]]:
        entry = (asyncio.get_running_loop(), asyncio.Queue(maxsize=QUEUE_SIZE))
        with self._lock:
            self._subscribers.add(entry)
        return entry

    def unsubscribe(self, entry: tuple[asyncio.AbstractEventLoop, asyncio.Queue[dict[str, Any]]]) -> None:
        with self._lock:
            self._subscribers.discard(entry)

    def publish(self, event: dict[str, Any]) -> None:
        """Safe to call from any thread."""
        with self._lock:
            subscribers = list(self._subscribers)
        for loop, queue in subscribers:
            def put(q: asyncio.Queue[dict[str, Any]] = queue) -> None:
                if q.full():
                    self.dropped += 1  # a slow client loses old updates; it never blocks the workflow
                    return
                q.put_nowait(event)
            try:
                loop.call_soon_threadsafe(put)
            except RuntimeError:
                self.unsubscribe((loop, queue))  # that loop has closed

    @property
    def listeners(self) -> int:
        return len(self._subscribers)


def _authenticate(websocket: WebSocket, token: str) -> User | None:
    state = websocket.app.state
    try:
        claims = decode_access_token(token, state.settings)
    except InvalidTokenError:
        return None
    with state.session_factory() as session:
        if session.get(RevokedToken, claims.jti) is not None:
            return None
        user = session.get(User, claims.user_id)
        return user if user is not None and user.is_active else None


@router.websocket("/ws/events")
async def events(websocket: WebSocket) -> None:
    await websocket.accept()
    try:
        first = await asyncio.wait_for(websocket.receive_text(), AUTH_TIMEOUT_SECONDS)
        token = json.loads(first).get("token", "")
    except (asyncio.TimeoutError, ValueError, AttributeError, WebSocketDisconnect):
        await websocket.close(code=4401, reason="authentication required")
        return
    user = await asyncio.to_thread(_authenticate, websocket, str(token))
    if user is None:
        await websocket.close(code=4401, reason="invalid or expired token")
        return
    bus: EventBus = websocket.app.state.event_bus
    entry = bus.subscribe()
    await websocket.send_json({"type": "subscribed", "role": user.role.value})
    try:
        while True:
            try:
                event = await asyncio.wait_for(entry[1].get(), HEARTBEAT_SECONDS)
            except asyncio.TimeoutError:
                event = {"type": "heartbeat"}
            await websocket.send_json(event)
    except (WebSocketDisconnect, RuntimeError):
        pass
    finally:
        bus.unsubscribe(entry)
