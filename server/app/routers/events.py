"""Router nhận sự kiện (/events) và đồng bộ heartbeat (/heartbeat).

Ngoài ra là các endpoint phía agent cho yêu cầu của trẻ (NT3) và gỡ cài đặt hợp pháp (F4):
- ``POST /device/requests``   gửi "Xin thêm giờ" / "Em nghĩ trang này bị chặn nhầm".
- ``GET  /device/requests``   agent lấy phản hồi của phụ huynh để hiển thị trên Tray UI.
- ``POST /device/uninstall``  xác minh mật khẩu phụ huynh trên máy trẻ và ghi sự kiện gỡ.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import get_db
from app.models import (
    EVENT_TYPES,
    Child,
    ChildRequest,
    DailyAppGroupUsage,
    DailyUsage,
    Device,
    Event,
    User,
    utcnow,
)
from app.security import (
    consume_totp,
    decrypt_field,
    encrypt_field,
    enforce_rate_limit,
    iso,
    require_device,
    verify_password,
)
from app.services import (
    audit,
    is_valid_domain,
    local_day,
    normalize_domain,
    get_or_create_policy,
    minimize_subject,
    parse_ts,
    serialize_request,
    take_pending_commands,
)

router = APIRouter(tags=["events"])

MAX_BATCH = 500


class HeartbeatIn(BaseModel):
    device_id: str | None = None
    policy_version: int = Field(default=0, ge=0, le=2**31 - 1)
    used_seconds_today: int = Field(default=0, ge=0, le=24 * 3600)
    is_locked: bool = False
    # NaN/Infinity/số khổng lồ trước đây gây lỗi 500 (tràn số khi lưu clock_skew_sec)
    agent_utc_ts: float | None = Field(default=None, ge=0, le=4e9, allow_inf_nan=False)
    # Ngày của bộ đếm used_seconds_today theo agent (YYYY-MM-DD). Không gửi → ngày địa phương.
    usage_day: str | None = Field(default=None, pattern=r"^\d{4}-\d{2}-\d{2}$")
    # Bộ đếm độc lập theo nhóm ứng dụng (F1 NÊN CÓ): {group_id: used_seconds}
    app_group_usage: dict[str, int] = Field(default_factory=dict)

    @field_validator("app_group_usage")
    @classmethod
    def _validate_group_usage(cls, v: dict[str, int]) -> dict[str, int]:
        if len(v) > 20:
            raise ValueError("app_group_usage tối đa 20 nhóm")
        cleaned: dict[str, int] = {}
        for gid, sec in v.items():
            key = str(gid).strip().lower()
            if not key or len(key) > 32 or not all(c.isalnum() or c in "_-" for c in key):
                raise ValueError(f"group_id không hợp lệ: {gid!r}")
            val = int(sec)
            if not 0 <= val <= 24 * 3600:
                raise ValueError(f"Thời lượng nhóm {gid} phải trong khoảng 0..86400 giây")
            cleaned[key] = val
        return cleaned


class EventIn(BaseModel):
    """Đúng lược đồ F3 + idempotency_key. Trường lạ bị từ chối (extra='forbid')."""

    model_config = {"extra": "forbid"}

    idempotency_key: str = Field(min_length=8, max_length=64)
    ts: str | float
    device_id: str | None = None
    child_id: str | None = None
    type: str
    subject: str = Field(max_length=2048)
    duration_sec: int = Field(default=0, ge=0, le=24 * 3600)
    policy_id: str = Field(default="", max_length=32)

    @field_validator("type")
    @classmethod
    def _type_in_enum(cls, v: str) -> str:
        if v not in EVENT_TYPES:
            raise ValueError("type không thuộc tập sự kiện cho phép (F3)")
        return v


class EventBatchIn(BaseModel):
    events: list[EventIn] = Field(max_length=MAX_BATCH)


class DeviceRequestIn(BaseModel):
    kind: Literal["extra_time", "false_positive"]
    requested_minutes: int | None = Field(default=None, ge=5, le=240)
    subject: str | None = Field(default=None, max_length=253)
    reason: str = Field(default="", max_length=300)


class UninstallIn(BaseModel):
    parent_password: str = Field(min_length=1, max_length=256)
    reason: str = Field(default="", max_length=200)
    totp_code: str = Field(default="", max_length=8)


@router.post("/heartbeat")
def heartbeat(
    body: HeartbeatIn,
    request: Request,
    device: Device = Depends(require_device),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    enforce_rate_limit(request, f"hb:{device.id}", 30)
    if body.device_id and body.device_id != device.id:
        # token của thiết bị A không được dùng để báo cáo thay thiết bị B
        raise HTTPException(status.HTTP_403_FORBIDDEN, "device_id không khớp với token.")

    settings = get_settings()
    now = utcnow()
    server_ts = now.replace(tzinfo=timezone.utc).timestamp()

    device.last_heartbeat_at = now
    device.last_policy_version = int(body.policy_version)
    device.used_seconds_today = int(body.used_seconds_today)
    device.is_locked = bool(body.is_locked)
    skew = int(round(body.agent_utc_ts - server_ts)) if body.agent_utc_ts is not None else 0
    skew = max(-(10**9), min(10**9, skew))
    device.clock_skew_sec = skew

    # Tổng hợp thời lượng theo ngày: lấy giá trị lớn nhất trong ngày (agent đếm tăng dần)
    # Dùng đúng ngày của bộ đếm trên agent (agent reset lúc 0h giờ địa phương) để không lệch ngày 0h–7h VN
    day = body.usage_day or local_day(now)
    try:
        day_ok = abs((datetime.strptime(day, "%Y-%m-%d") - now).days) <= 2
    except ValueError:
        day_ok = False
    if not day_ok:
        raise HTTPException(422, "usage_day lệch quá xa thời gian server.")
    stmt = sqlite_insert(DailyUsage).values(
        child_id=device.child_id, device_id=device.id, day=day, used_seconds=int(body.used_seconds_today)
    )
    stmt = stmt.on_conflict_do_update(
        index_elements=["device_id", "day"],
        set_={"used_seconds": func.max(DailyUsage.used_seconds, stmt.excluded.used_seconds)},
    )
    db.execute(stmt)

    for gid, sec in body.app_group_usage.items():
        gstmt = sqlite_insert(DailyAppGroupUsage).values(
            child_id=device.child_id, device_id=device.id, day=day, group_id=gid, used_seconds=int(sec)
        )
        gstmt = gstmt.on_conflict_do_update(
            index_elements=["device_id", "day", "group_id"],
            set_={"used_seconds": func.max(DailyAppGroupUsage.used_seconds, gstmt.excluded.used_seconds)},
        )
        db.execute(gstmt)

    child = db.get(Child, device.child_id)
    pol = get_or_create_policy(db, child)
    pending = take_pending_commands(db, device)
    db.commit()

    return {
        "ok": True,
        "device_id": device.id,
        "latest_policy_version": pol.version,
        "policy_id": pol.id,
        "server_utc_ts": server_ts,
        "clock_skew_sec": skew,
        "clock_skew_warning": abs(skew) > settings.clock_skew_warn_sec,
        "next_heartbeat_sec": settings.heartbeat_interval_sec,
        "pending_commands": pending,
    }


@router.post("/events")
def ingest_events(
    body: EventBatchIn,
    request: Request,
    device: Device = Depends(require_device),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    enforce_rate_limit(request, f"ev:{device.id}", 60)
    accepted, duplicates, rejected = 0, 0, 0
    now = utcnow()
    # Sự kiện cũ hơn thời hạn lưu trữ hoặc ở tương lai > 1 ngày: bỏ qua TỪNG sự kiện thay vì
    # từ chối cả lô (agent gửi lại đúng lô cũ → một sự kiện hỏng sẽ chặn hàng đợi mãi mãi).
    oldest = now - timedelta(days=get_settings().retention_days)
    newest = now + timedelta(days=1)
    keys = [e.idempotency_key for e in body.events]
    existing = set(
        db.scalars(select(Event.idempotency_key).where(Event.idempotency_key.in_(keys))).all()
    ) if keys else set()
    seen: set[str] = set()
    for ev in body.events:
        if ev.idempotency_key in existing or ev.idempotency_key in seen:
            duplicates += 1
            continue
        seen.add(ev.idempotency_key)
        try:
            ts = parse_ts(ev.ts)
        except ValueError:
            rejected += 1
            continue
        if not oldest <= ts <= newest:
            rejected += 1
            continue
        # Dùng INSERT ... ON CONFLICT DO NOTHING từng dòng: nếu 1 sự kiện bị race trùng khóa,
        # chỉ riêng dòng đó tính là duplicate thay vì rollback cả lô làm mất các sự kiện hợp lệ khác.
        # Không tin child_id/device_id do agent gửi: lấy từ token (chống giả mạo chéo).
        res = db.execute(
            sqlite_insert(Event)
            .values(
                idempotency_key=ev.idempotency_key,
                ts=ts,
                device_id=device.id,
                child_id=device.child_id,
                type=ev.type,
                subject=minimize_subject(ev.type, ev.subject),
                duration_sec=int(ev.duration_sec),
                policy_id=ev.policy_id[:32],
            )
            .on_conflict_do_nothing(index_elements=["idempotency_key"])
        )
        if (res.rowcount or 0) == 1:
            accepted += 1
        else:
            duplicates += 1
    db.commit()
    return {"ok": True, "accepted": accepted, "duplicates": duplicates, "rejected": rejected}


@router.post("/device/requests", status_code=201)
def create_device_request(
    body: DeviceRequestIn,
    request: Request,
    device: Device = Depends(require_device),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    enforce_rate_limit(request, f"req:{device.id}", 6)  # chống trẻ spam yêu cầu
    subject = None
    if body.kind == "false_positive":
        if not body.subject:
            raise HTTPException(422, "Cần tên miền bị chặn nhầm (subject).")
        # Giữ nguyên hostname trẻ báo (1 trường do trẻ tự nhập, không phải dữ liệu giám sát) để
        # phụ huynh duyệt đúng tên miền; rút gọn về cấp 2 sẽ làm duyệt xong vẫn bị chặn.
        subject = normalize_domain(body.subject)
        if not is_valid_domain(subject):
            raise HTTPException(422, "subject phải là một tên miền hợp lệ.")
    minutes = body.requested_minutes or (15 if body.kind == "extra_time" else None)
    req = ChildRequest(
        child_id=device.child_id,
        device_id=device.id,
        kind=body.kind,
        requested_minutes=minutes if body.kind == "extra_time" else None,
        subject=subject,
        reason_enc=encrypt_field(body.reason.strip(), aad="request.reason") if body.reason else None,
    )
    db.add(req)
    # Sự kiện unlock_request (F3) để trẻ & phụ huynh cùng thấy trong báo cáo
    db.add(
        Event(
            idempotency_key=str(uuid.uuid4()),
            ts=utcnow(),
            device_id=device.id,
            child_id=device.child_id,
            type="unlock_request",
            subject=body.kind if body.kind == "extra_time" else (subject or "false_positive"),
            duration_sec=(minutes or 0) * 60 if body.kind == "extra_time" else 0,
            policy_id="",
        )
    )
    db.commit()
    return serialize_request(req)


@router.get("/device/requests")
def list_device_requests(
    device: Device = Depends(require_device), db: Session = Depends(get_db)
) -> dict[str, Any]:
    rows = db.scalars(
        select(ChildRequest)
        .where(ChildRequest.child_id == device.child_id)
        .order_by(ChildRequest.created_at.desc())
        .limit(20)
    ).all()
    return {"requests": [serialize_request(r) for r in rows]}


@router.post("/device/uninstall")
async def lawful_uninstall(
    body: UninstallIn,
    request: Request,
    device: Device = Depends(require_device),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    settings = get_settings()
    enforce_rate_limit(request, f"uninstall:{device.id}", 5)
    child = db.get(Child, device.child_id)
    parent = db.get(User, child.parent_id) if child is not None else None
    if parent is not None:
        enforce_rate_limit(request, f"uninstall_parent:{parent.id}", 5)
    now = utcnow()
    if parent is not None and parent.locked_until and parent.locked_until > now:
        minutes = max(1, int((parent.locked_until - now).total_seconds() // 60) + 1)
        raise HTTPException(
            status.HTTP_423_LOCKED,
            f"Tài khoản phụ huynh tạm khóa do nhập sai nhiều lần. Thử lại sau {minutes} phút.",
        )
    pw_ok = (
        await run_in_threadpool(verify_password, parent.password_hash, body.parent_password)
        if parent is not None
        else False
    )
    if parent is None or not pw_ok:
        if parent is not None:
            parent.failed_login_count += 1
            if parent.failed_login_count >= settings.login_max_failures:
                parent.locked_until = now + timedelta(seconds=settings.login_lockout_sec)
                parent.failed_login_count = 0
                audit(
                    db,
                    request=request,
                    actor=parent,
                    action="account_locked",
                    target_type="user",
                    target_id=parent.id,
                    new_value={"locked_until": iso(parent.locked_until)},
                )
        audit(db, request=request, actor=None, actor_label=f"agent:{device.id}",
              action="uninstall_denied", target_type="device", target_id=device.id,
              child_id=child.id if child else device.child_id)
        db.commit()
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Mật khẩu phụ huynh không đúng.")

    if parent.totp_enabled and parent.totp_secret_enc:
        if not consume_totp(parent, body.totp_code, db=db):
            parent.failed_login_count += 1
            if parent.failed_login_count >= settings.login_max_failures:
                parent.locked_until = now + timedelta(seconds=settings.login_lockout_sec)
                parent.failed_login_count = 0
                audit(
                    db,
                    request=request,
                    actor=parent,
                    action="account_locked",
                    target_type="user",
                    target_id=parent.id,
                    new_value={"locked_until": iso(parent.locked_until)},
                )
            audit(db, request=request, actor=None, actor_label=f"agent:{device.id}",
                  action="uninstall_denied", target_type="device", target_id=device.id,
                  child_id=child.id if child else device.child_id)
            db.commit()
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Cần mã xác thực 2 yếu tố (TOTP) hợp lệ và chưa qua sử dụng.")

    parent.failed_login_count = 0
    parent.locked_until = None
    audit(db, request=request, actor=None, actor_label=f"agent:{device.id}",
          action="uninstall_authorized", target_type="device", target_id=device.id,
          child_id=child.id if child else device.child_id,
          new_value={"reason_provided": bool(body.reason)})  # không lưu lý do dạng rõ trong audit 365 ngày
    db.commit()
    return {"ok": True, "authorized": True}
