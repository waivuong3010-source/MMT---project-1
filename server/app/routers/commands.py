"""Router WebSocket lệnh khẩn (/commands) với độ trễ mục tiêu < 5 giây.

- ``WS /commands`` (agent, header ``Authorization: Bearer <access_token>``): server đẩy
  ``{"command_id", "action", "issued_at"}`` ngay khi phụ huynh bấm nút. Khi kết nối lại,
  agent nhận luôn các lệnh còn tồn. Nếu WebSocket đứt, lệnh vẫn được giao qua heartbeat.
- ``POST /commands/{device_id}`` (parent, CSRF): ``{"action": "LOCK_NOW" | "UNLOCK_NOW" |
  "ADD_15_MIN" | "WIPE_LOCAL_DATA"}``.
"""

from __future__ import annotations

import asyncio

from fastapi import APIRouter, Body, Depends, Request, WebSocket, WebSocketDisconnect, status
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import SessionLocal, get_db
from app.models import Device, utcnow
from app.security import (
    AuthContext,
    bearer_token,
    device_from_token,
    get_owned_device,
    iso,
    require_csrf,
    require_roles,
)
from app.services import audit, command_hub, dispatch_command, take_pending_commands

router = APIRouter(tags=["commands"])

REVALIDATE_SEC = 30.0


@router.post("/commands/{device_id}")
async def push_command(
    device_id: str,
    request: Request,
    action: str = Body(..., embed=True),
    ctx: AuthContext = Depends(require_roles("parent", "admin")),
    _csrf: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
):
    device = get_owned_device(db, ctx.user, device_id)
    return await send_command(db, ctx, device, action.upper(), request)


async def send_command(db: Session, ctx: AuthContext, device: Device, action: str, request: Request) -> dict:
    cmd = await dispatch_command(db, device, action, ctx.user)
    audit(db, request=request, actor=ctx.user, action=f"command_{action}", target_type="device",
          target_id=device.id, child_id=device.child_id,
          new_value={"delivered_via_ws": cmd.delivered_at is not None})
    db.commit()
    return {
        "ok": True,
        "command_id": cmd.id,
        "action": cmd.action,
        "delivered": cmd.delivered_at is not None,
        "issued_at": iso(cmd.created_at),
        "note": None if cmd.delivered_at else "Thiết bị đang ngoại tuyến — lệnh sẽ giao ở heartbeat kế tiếp.",
    }


@router.websocket("/commands")
async def commands_ws(ws: WebSocket) -> None:
    origin = ws.headers.get("origin")
    allowed = get_settings().allowed_origins
    if origin and origin not in allowed:
        # Agent không phải trình duyệt nên không gửi Origin; chặn trang web lạ mở WS
        await ws.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    db = SessionLocal()
    device_id: str | None = None
    try:
        device = device_from_token(db, bearer_token(ws.headers))
        if device is None:
            await ws.close(code=4401)
            return
        device_id = device.id
        await ws.accept()
        await command_hub.register(device_id, ws)

        # Giao các lệnh còn tồn (phát sinh khi thiết bị ngoại tuyến)
        for msg in take_pending_commands(db, device):
            await ws.send_json(msg)
        device.last_heartbeat_at = utcnow()
        db.commit()

        while True:
            try:
                await asyncio.wait_for(ws.receive_text(), timeout=REVALIDATE_SEC)
            except asyncio.TimeoutError:
                # Kiểm tra lại: thiết bị bị thu hồi → đóng kết nối
                db.expire_all()
                dev = db.get(Device, device_id)
                if dev is None or dev.revoked_at is not None:
                    await ws.close(code=4401)
                    break
    except WebSocketDisconnect:
        pass
    finally:
        if device_id is not None:
            await command_hub.unregister(device_id, ws)
        db.close()
