"""Router quản lý và phát hành chính sách (/policy) có đánh số phiên bản và HMAC.

- ``GET /policy``              (agent, Bearer)   → chính sách mới nhất kèm ``signature_hmac``.
- ``GET /policies/{child_id}`` (parent/child-view/admin) → xem chính sách (NT5: trẻ được xem).
- ``PUT /policies/{child_id}`` (parent, CSRF)    → sửa, tự tăng ``policy_version``, ký HMAC,
  ghi audit (giá trị cũ/mới). Agent nhận trong ≤ 60 giây qua heartbeat (F4).
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Body, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Child, Device
from app.security import AuthContext, get_owned_child, require_auth, require_csrf, require_device
from app.services import (
    get_or_create_policy,
    notify_policy_sync,
    publish_policy,
    set_parent_pause,
    signed_policy_document,
)

router = APIRouter(tags=["policy"])


class PauseIn(BaseModel):
    minutes: int = Field(default=120, ge=1, le=120)


@router.get("/policy")
def get_policy_for_device(device: Device = Depends(require_device), db: Session = Depends(get_db)):
    child = db.get(Child, device.child_id)
    pol = get_or_create_policy(db, child)
    doc = signed_policy_document(db, pol)
    db.commit()
    return doc


@router.get("/policies/{child_id}")
def get_policy_for_user(
    child_id: str, ctx: AuthContext = Depends(require_auth), db: Session = Depends(get_db)
):
    child = get_owned_child(db, ctx.user, child_id)
    pol = get_or_create_policy(db, child)
    doc = signed_policy_document(db, pol)
    db.commit()
    return doc


@router.put("/policies/{child_id}")
async def update_policy(
    child_id: str,
    request: Request,
    changes: dict[str, Any] = Body(...),
    ctx: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
):
    if ctx.role not in ("parent", "admin"):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Chỉ phụ huynh được thay đổi chính sách.")
    child = get_owned_child(db, ctx.user, child_id)
    doc = publish_policy(db, child=child, changes=changes, actor=ctx.user, request=request)
    await notify_policy_sync(child)
    return doc


@router.post("/policies/{child_id}/pause")
async def pause_policy(
    child_id: str,
    request: Request,
    body: PauseIn = Body(default_factory=PauseIn),
    ctx: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
):
    if ctx.role not in ("parent", "admin"):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Chỉ phụ huynh được bật chế độ tạm nghỉ.")
    child = get_owned_child(db, ctx.user, child_id)
    doc = set_parent_pause(db, child=child, minutes=body.minutes, actor=ctx.user, request=request)
    await notify_policy_sync(child)
    return doc


@router.post("/policies/{child_id}/resume")
async def resume_policy(
    child_id: str,
    request: Request,
    ctx: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
):
    if ctx.role not in ("parent", "admin"):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Chỉ phụ huynh được tắt chế độ tạm nghỉ.")
    child = get_owned_child(db, ctx.user, child_id)
    doc = set_parent_pause(db, child=child, minutes=None, actor=ctx.user, request=request)
    await notify_policy_sync(child)
    return doc
