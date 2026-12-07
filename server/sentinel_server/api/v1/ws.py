"""Authenticated, tenant-isolated WebSocket endpoint for live SOC alerts."""

from fastapi import APIRouter, Query, WebSocket, WebSocketDisconnect
import jwt

from sentinel_server.config import get_settings
from sentinel_server.database import SessionLocal
from sentinel_server.models import OrganizationMembership
from sentinel_server.services.ws_manager import ws_manager

router = APIRouter(tags=["WebSocket"])


@router.websocket("/ws")
async def org_websocket(
    websocket: WebSocket,
    token: str = Query(...),
    org_id: str = Query(...),
):
    settings = get_settings()
    try:
        payload = jwt.decode(token, settings.jwt_secret, algorithms=[settings.jwt_algorithm])
        user_id = payload.get("sub")
    except jwt.InvalidTokenError:
        await websocket.close(code=4401)
        return

    db = SessionLocal()
    try:
        membership = (
            db.query(OrganizationMembership)
            .filter(
                OrganizationMembership.user_id == user_id,
                OrganizationMembership.organization_id == org_id,
            )
            .first()
        )
        if not membership:
            await websocket.close(code=4403)
            return
    finally:
        db.close()

    await ws_manager.connect(org_id, websocket)
    try:
        while True:
            # Keep connection alive; ignore/ack client pings
            msg = await websocket.receive_text()
            if msg == "ping":
                await websocket.send_json({"type": "pong"})
    except WebSocketDisconnect:
        await ws_manager.disconnect(org_id, websocket)
    except Exception:
        await ws_manager.disconnect(org_id, websocket)
