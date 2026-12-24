"""Router ghép đôi thiết bị (/enroll) và cấp/thu hồi token thiết bị.

Luồng (mục 4.3 đề bài):
1. Phụ huynh đăng nhập dashboard → ``POST /enroll/code`` tạo mã 8 ký tự, hạn 10 phút.
   Đây là điểm ghi nhận **sự đồng ý của cha mẹ** (NĐ 13/2023): lưu ai tạo, lúc nào, IP nào.
2. Agent trên máy trẻ gửi ``POST /enroll`` {code, device_fingerprint} → server trả
   ``device_id``, ``child_id``, ``access_token`` (15 phút), ``refresh_token`` (30 ngày).
3. Agent làm mới token bằng ``POST /enroll/refresh``; phụ huynh gỡ thiết bị bằng
   ``POST /devices/{device_id}/revoke`` → mọi token bị đưa vào danh sách thu hồi.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import get_db
from app.models import Child, Device, DeviceToken, EnrollCode, User, utcnow
from app.security import (
    AuthContext,
    client_ip,
    device_and_token_from_raw,
    encrypt_field,
    enforce_rate_limit,
    get_owned_child,
    get_owned_device,
    hash_device_secret,
    iso,
    issue_device_tokens,
    new_enroll_code,
    owned_children_stmt,
    require_auth,
    require_csrf,
    require_roles,
    revoke_device_tokens,
)
from app.services import (
    AGE_GROUPS,
    active_parent_pause_until,
    active_reward_bonus_minutes,
    audit,
    child_display_name,
    command_hub,
    get_or_create_policy,
    local_now,
    policy_body,
    serialize_device,
    today_used_minutes,
)

router = APIRouter(tags=["enroll"])


class EnrollCodeIn(BaseModel):
    child_id: str


class EnrollIn(BaseModel):
    code: str = Field(min_length=8, max_length=16)
    device_fingerprint: str = Field(min_length=8, max_length=512)
    device_name: str | None = Field(default=None, max_length=80)


class RefreshIn(BaseModel):
    refresh_token: str


class ChildIn(BaseModel):
    display_name: str = Field(min_length=1, max_length=60)
    age_group: str = "6-11"


# ---------------------------------------------------------------------------
# Nghiệp vụ dùng lại cho cả API JSON và dashboard HTML
# ---------------------------------------------------------------------------
def create_enroll_code(db: Session, user: User, child: Child, request: Request) -> dict[str, Any]:
    settings = get_settings()
    code = new_enroll_code()
    expires = utcnow() + timedelta(seconds=settings.enroll_code_ttl_sec)
    db.add(
        EnrollCode(
            code_hash=hash_device_secret("enroll:" + code),
            child_id=child.id,
            created_by=user.id,
            created_ip=client_ip(request),
            expires_at=expires,
        )
    )
    audit(db, request=request, actor=user, action="enroll_code_created", target_type="child",
          target_id=child.id, child_id=child.id, new_value={"expires_at": iso(expires)})
    db.commit()
    return {"code": code, "child_id": child.id, "expires_at": iso(expires),
            "ttl_sec": settings.enroll_code_ttl_sec}


async def revoke_device(db: Session, user: User, device: Device, request: Request) -> dict[str, Any]:
    if device.revoked_at is None:
        device.revoked_at = utcnow()
    revoked = revoke_device_tokens(db, device.id)
    audit(db, request=request, actor=user, action="device_revoked", target_type="device",
          target_id=device.id, child_id=device.child_id, old_value={"active": True},
          new_value={"active": False, "tokens_revoked": revoked})
    db.commit()
    await command_hub.close_device(device.id)
    return {"ok": True, "device_id": device.id, "tokens_revoked": revoked}


def serialize_child(db: Session, child: Child) -> dict[str, Any]:
    pol = get_or_create_policy(db, child)
    body = policy_body(pol)
    base_quota = (
        body.get("daily_quota_weekend_min", 120)
        if local_now().weekday() >= 5
        else body.get("daily_quota_weekday_min", 90)
    )
    reward_bonus = active_reward_bonus_minutes(body)
    pause_until = active_parent_pause_until(body)
    quota = base_quota + reward_bonus
    used = today_used_minutes(db, child.id)
    return {
        "child_id": child.id,
        "owner_id": child.parent_id,
        "name": child_display_name(child),
        "age_group": child.age_group,
        "used_minutes": used,
        "quota_minutes": quota,
        "reward_bonus_minutes": reward_bonus,
        "remaining_minutes": max(0, quota - used),
        "parent_paused": pause_until is not None,
        "parent_pause_until": pause_until,
        "policy_id": pol.id,
        "policy_version": pol.version,
    }


# ---------------------------------------------------------------------------
# Hồ sơ trẻ (1 phụ huynh : n trẻ)
# ---------------------------------------------------------------------------
@router.get("/children")
def list_children(ctx: AuthContext = Depends(require_auth), db: Session = Depends(get_db)):
    children = db.scalars(owned_children_stmt(ctx.user).order_by(Child.created_at)).all()
    out = [serialize_child(db, c) for c in children]
    db.commit()
    return {"children": out}


@router.post("/children", status_code=201)
def create_child(
    body: ChildIn,
    request: Request,
    ctx: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
):
    if ctx.role != "parent":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Chỉ phụ huynh được tạo hồ sơ trẻ.")
    clean_name = body.display_name.strip()
    if not clean_name:
        raise HTTPException(422, "Tên hiển thị của trẻ không được để trống.")
    if body.age_group not in AGE_GROUPS:
        raise HTTPException(422, "age_group không hợp lệ")
    child = create_child_profile(db, ctx.user, clean_name, body.age_group, request)
    return serialize_child(db, child)


def create_child_profile(db: Session, parent: User, name: str, age_group: str, request: Request) -> Child:
    child = Child(
        parent_id=parent.id,
        display_name_enc=encrypt_field(name, aad="child.name"),
        age_group=age_group,
    )
    db.add(child)
    db.flush()
    get_or_create_policy(db, child)
    audit(db, request=request, actor=parent, action="child_created", target_type="child",
          target_id=child.id, child_id=child.id, new_value={"age_group": child.age_group})
    db.commit()
    return child


@router.get("/children/{child_id}/devices")
def list_devices(child_id: str, ctx: AuthContext = Depends(require_auth), db: Session = Depends(get_db)):
    child = get_owned_child(db, ctx.user, child_id)
    return {"devices": [serialize_device(d) for d in child.devices]}


# ---------------------------------------------------------------------------
# Ghép đôi
# ---------------------------------------------------------------------------
@router.post("/enroll/code", status_code=201)
def enroll_code(
    body: EnrollCodeIn,
    request: Request,
    ctx: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
):
    if ctx.role != "parent":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Chỉ phụ huynh được tạo mã ghép đôi.")
    child = get_owned_child(db, ctx.user, body.child_id)
    return create_enroll_code(db, ctx.user, child, request)


@router.post("/enroll")
def enroll(body: EnrollIn, request: Request, db: Session = Depends(get_db)):
    # Chống dò mã: 32^8 ≈ 1,1·10^12 tổ hợp + giới hạn 10 lần/phút/IP
    enforce_rate_limit(request, "enroll", 10)
    code = body.code.strip().upper()
    rec = db.scalar(
        select(EnrollCode).where(EnrollCode.code_hash == hash_device_secret("enroll:" + code))
    )
    now = utcnow()
    if rec is None or rec.used_at is not None or rec.expires_at <= now:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Mã ghép đôi không hợp lệ hoặc đã hết hạn.")
    # Dùng mã một lần NGUYÊN TỬ: hai yêu cầu đồng thời cùng mã chỉ một yêu cầu thắng
    claimed = db.execute(
        update(EnrollCode)
        .where(EnrollCode.id == rec.id, EnrollCode.used_at.is_(None), EnrollCode.expires_at > now)
        .values(used_at=now)
    )
    if (claimed.rowcount or 0) != 1:
        db.rollback()
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Mã ghép đôi không hợp lệ hoặc đã hết hạn.")
    db.refresh(rec)

    device = Device(
        child_id=rec.child_id,
        name=(body.device_name or "Máy tính của trẻ").strip()[:80],
        fingerprint_hash=hash_device_secret("fp:" + body.device_fingerprint),
        consent_user_id=rec.created_by,
        consent_ip=rec.created_ip,
    )
    db.add(device)
    db.flush()
    tokens = issue_device_tokens(db, device)
    child = db.get(Child, rec.child_id)
    pol = get_or_create_policy(db, child)
    # Không đưa consent_ip vào new_value vì child-view xem được device_enrolled (IP đã có ở AuditLog.ip & Device.consent_ip)
    audit(db, request=request, actor=None, actor_label=f"agent:{device.id}", action="device_enrolled",
          target_type="device", target_id=device.id, child_id=rec.child_id,
          new_value={"consent_by": rec.created_by, "device_name": device.name})
    db.commit()
    return {
        "device_id": device.id,
        "child_id": rec.child_id,
        "child_name": child_display_name(child) if child is not None else "Em",
        "policy_id": pol.id,
        "latest_policy_version": pol.version,
        # Cấp phát 1 lần qua HTTPS/TLS khi ghép đôi bằng mã hợp lệ để Agent luôn khớp khóa HMAC với Server
        "hmac_secret": get_settings().policy_hmac_secret,
        **tokens,
    }


@router.post("/enroll/refresh")
def refresh(body: RefreshIn, request: Request, db: Session = Depends(get_db)):
    enforce_rate_limit(request, "refresh", 30)
    pair = device_and_token_from_raw(db, body.refresh_token, kind="refresh")
    if pair is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Refresh token không hợp lệ hoặc đã thu hồi.")
    device, tok = pair
    now = utcnow()
    # Thu hồi nguyên tử refresh token hiện tại: chống 2 yêu cầu đồng thời xoay vòng trùng
    claimed = db.execute(
        update(DeviceToken)
        .where(DeviceToken.id == tok.id, DeviceToken.revoked_at.is_(None), DeviceToken.expires_at > now)
        .values(revoked_at=now)
    )
    if (claimed.rowcount or 0) != 1:
        db.rollback()
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Refresh token không hợp lệ hoặc đã thu hồi.")
    # Xoay vòng: thu hồi mọi token cũ còn lại của thiết bị rồi cấp cặp mới
    revoke_device_tokens(db, device.id)
    tokens = issue_device_tokens(db, device)
    db.commit()
    return {"device_id": device.id, "child_id": device.child_id, **tokens}


@router.post("/devices/{device_id}/revoke")
async def revoke(
    device_id: str,
    request: Request,
    ctx: AuthContext = Depends(require_roles("parent", "admin")),
    _csrf: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
):
    device = get_owned_device(db, ctx.user, device_id)
    return await revoke_device(db, ctx.user, device, request)
