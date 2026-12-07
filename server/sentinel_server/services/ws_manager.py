"""Tenant-isolated WebSocket connection manager for live SOC updates."""

import asyncio
import logging
from typing import Any, Dict, Set

from fastapi import WebSocket

logger = logging.getLogger(__name__)


class OrgWebSocketManager:
    """Broadcasts live incidents and telemetry strictly within an organization's sockets."""

    def __init__(self) -> None:
        self._rooms: Dict[str, Set[WebSocket]] = {}
        self._lock = asyncio.Lock()

    async def connect(self, org_id: str, websocket: WebSocket) -> None:
        await websocket.accept()
        async with self._lock:
            self._rooms.setdefault(org_id, set()).add(websocket)
        logger.debug("WebSocket connected for org %s", org_id)

    async def disconnect(self, org_id: str, websocket: WebSocket) -> None:
        async with self._lock:
            sockets = self._rooms.get(org_id)
            if sockets and websocket in sockets:
                sockets.remove(websocket)
                if not sockets:
                    self._rooms.pop(org_id, None)

    async def broadcast_org(self, org_id: str, event_type: str, payload: Dict[str, Any]) -> None:
        async with self._lock:
            targets = list(self._rooms.get(org_id, set()))

        if not targets:
            return

        message = {"type": event_type, "data": payload}
        stale: list[WebSocket] = []
        for ws in targets:
            try:
                await ws.send_json(message)
            except Exception:
                stale.append(ws)

        if stale:
            async with self._lock:
                room = self._rooms.get(org_id)
                if room:
                    for ws in stale:
                        room.discard(ws)


ws_manager = OrgWebSocketManager()
