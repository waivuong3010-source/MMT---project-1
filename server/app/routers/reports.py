"""Router báo cáo (/reports) và xóa toàn bộ dữ liệu trẻ (F3).

- ``GET  /reports/summary?child_id=&days=7``  biểu đồ ngày/tuần, top 10 app & tên miền,
  số lần chặn, danh sách yêu cầu. Trẻ (child-view) xem CÙNG bộ dữ liệu (NT5).
- ``GET  /reports/export.csv?child_id=``      xuất báo cáo tuần ra CSV (NÊN CÓ).
- ``GET  /requests?child_id=``                yêu cầu của trẻ (NT3).
- ``POST /requests/{id}/decide``              phụ huynh duyệt/từ chối, có phản hồi cho trẻ.
- ``POST /children/{child_id}/wipe``          "Xóa toàn bộ dữ liệu của con tôi": xóa trên server
  và đẩy ``WIPE_LOCAL_DATA`` tới mọi thiết bị của trẻ.
- ``POST /admin/purge``                       chạy ngay tác vụ xóa dữ liệu quá 90 ngày (admin).
"""

from __future__ import annotations

import csv
import io
import math
import uuid
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Child, ChildRequest, Device, Event, User, utcnow
from app.security import (
    AuthContext,
    encrypt_field,
    get_owned_child,
    owned_child_ids,
    require_auth,
    require_csrf,
    require_roles,
)
from app.services import (
    audit,
    build_report,
    child_display_name,
    dispatch_command,
    get_or_create_policy,
    notify_policy_sync,
    policy_body,
    publish_policy,
    purge_expired,
    serialize_request,
    wipe_child_activity,
)

router = APIRouter(tags=["reports"])


class DecisionIn(BaseModel):
    decision: Literal["approved", "denied"]
    note: str = Field(default="", max_length=300)


@router.get("/reports/summary")
def report_summary(
    child_id: str,
    days: int = Query(7, ge=1, le=90),
    ctx: AuthContext = Depends(require_auth),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    child = get_owned_child(db, ctx.user, child_id)
    report = build_report(db, child.id, days)
    report["child_name"] = child_display_name(child)
    return report


def _csv_safe(value: Any) -> Any:
    """Chống CSV/Formula injection: tên app/tên miền do máy trẻ gửi có thể bắt đầu bằng = + - @ hoặc khoảng trắng dẫn trước."""
    if isinstance(value, str):
        stripped = value.lstrip(" \t\r\n")
        if value[:1] in ("=", "+", "-", "@", "\t", "\r", "\n") or stripped[:1] in ("=", "+", "-", "@"):
            return "'" + value
    return value


class _SafeWriter:
    def __init__(self, buf: io.StringIO) -> None:
        self._w = csv.writer(buf)

    def writerow(self, row: list[Any]) -> None:
        self._w.writerow([_csv_safe(v) for v in row])


def report_to_csv(child_name: str, report: dict[str, Any]) -> str:
    buf = io.StringIO()
    w = _SafeWriter(buf)
    w.writerow(["OGK Weekly Report", child_name, report["from"], report["to"]])
    w.writerow([])
    w.writerow(["Section", "Item", "Value", "Unit"])
    for d in report["daily_usage"]:
        w.writerow(["DailyUsage", d["date"], d["minutes"], "minutes"])
    for a in report["top_apps"]:
        w.writerow(["TopApp", a["subject"], a["minutes"], "minutes"])
    for dom in report["top_domains"]:
        w.writerow(["TopDomain", dom["subject"], dom["count"], "queries"])
    w.writerow(["Summary", "BlockedCount", report["blocked_count"], "events"])
    w.writerow(["Summary", "WeeklyTotal", report["weekly_total_minutes"], "minutes"])
    return buf.getvalue()


@router.get("/reports/export.csv")
def report_csv(
    child_id: str,
    days: int = Query(7, ge=1, le=90),
    ctx: AuthContext = Depends(require_auth),
    db: Session = Depends(get_db),
) -> Response:
    child = get_owned_child(db, ctx.user, child_id)
    data = report_to_csv(child_display_name(child), build_report(db, child.id, days))
    return Response(
        data.encode("utf-8-sig"),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="ogk_weekly_report.csv"'},
    )


@router.get("/requests")
def list_requests(
    child_id: str | None = None,
    status_filter: str | None = Query(None, alias="status"),
    ctx: AuthContext = Depends(require_auth),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    ids = [get_owned_child(db, ctx.user, child_id).id] if child_id else owned_child_ids(db, ctx.user)
    stmt = select(ChildRequest).where(ChildRequest.child_id.in_(ids))
    if status_filter:
        stmt = stmt.where(ChildRequest.status == status_filter)
    rows = db.scalars(stmt.order_by(ChildRequest.created_at.desc()).limit(200)).all()
    return {"requests": [serialize_request(r) for r in rows]}


async def decide_request(
    db: Session, user: User, req_id: str, decision: str, note: str, request: Request
) -> dict[str, Any]:
    req = db.get(ChildRequest, req_id)
    # Kiểm tra sở hữu qua hồ sơ trẻ (404 nếu không thuộc phụ huynh này — chống IDOR)
    if req is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Không tìm thấy yêu cầu.")
    child = get_owned_child(db, user, req.child_id)
    if req.status != "pending":
        raise HTTPException(status.HTTP_409_CONFLICT, "Yêu cầu đã được xử lý.")
    # Chuyển trạng thái NGUYÊN TỬ: hai lần bấm "Đồng ý" đồng thời không cộng giờ hai lần
    claimed = db.execute(
        update(ChildRequest)
        .where(ChildRequest.id == req.id, ChildRequest.status == "pending")
        .values(status=decision, decided_at=utcnow(), decided_by=user.id)
    )
    if (claimed.rowcount or 0) != 1:
        db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "Yêu cầu đã được xử lý.")
    db.refresh(req)
    req.parent_note_enc = encrypt_field(note.strip(), aad="request.note") if note.strip() else None
    effects: dict[str, Any] = {}

    if decision == "approved":
        pol = get_or_create_policy(db, child)
        if req.kind == "extra_time":
            blocks = max(1, math.ceil((req.requested_minutes or 15) / 15))
            devices = [d for d in child.devices if d.revoked_at is None]
            for dev in devices:
                for _ in range(blocks):
                    await dispatch_command(db, dev, "ADD_15_MIN", user)
            effects = {"granted_minutes": blocks * 15, "devices": len(devices)}
            subject, duration = "extra_time", blocks * 15 * 60
        else:
            allowed = set(policy_body(pol).get("allowed_domains", []))
            if req.subject:
                allowed.add(req.subject)
            publish_policy(db, child=child, changes={"allowed_domains": sorted(allowed)},
                           actor=user, request=request)
            await notify_policy_sync(child)
            effects = {"allowed_domain": req.subject}
            subject, duration = req.subject or "false_positive", 0
        event_device = req.device_id or (child.devices[0].id if child.devices else None)
        if event_device:
            db.add(
                Event(
                    idempotency_key=str(uuid.uuid4()),
                    ts=utcnow(),
                    device_id=event_device,
                    child_id=child.id,
                    type="override_granted",
                    subject=subject,
                    duration_sec=duration,
                    policy_id=pol.id,
                )
            )

    audit(db, request=request, actor=user, action=f"request_{decision}", target_type="request",
          target_id=req.id, child_id=child.id, old_value={"status": "pending"},
          new_value={"status": decision, **effects})
    db.commit()
    out = serialize_request(req)
    out["effects"] = effects
    return out


@router.post("/requests/{req_id}/decide")
async def decide(
    req_id: str,
    body: DecisionIn,
    request: Request,
    ctx: AuthContext = Depends(require_roles("parent", "admin")),
    _csrf: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
):
    return await decide_request(db, ctx.user, req_id, body.decision, body.note, request)


async def wipe_child(db: Session, user: User, child: Child, request: Request) -> dict[str, Any]:
    counts = wipe_child_activity(db, child.id)
    db.commit()
    devices: list[Device] = [d for d in child.devices if d.revoked_at is None]
    for dev in devices:
        await dispatch_command(db, dev, "WIPE_LOCAL_DATA", user)
    audit(db, request=request, actor=user, action="child_data_wiped", target_type="child",
          target_id=child.id, child_id=child.id, old_value=counts,
          new_value={"wipe_local_sent_to": [d.id for d in devices]})
    db.commit()
    return {"ok": True, "deleted": counts, "agents_notified": len(devices)}


@router.post("/children/{child_id}/wipe")
async def wipe(
    child_id: str,
    request: Request,
    ctx: AuthContext = Depends(require_roles("parent", "admin")),
    _csrf: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
):
    child = get_owned_child(db, ctx.user, child_id)
    return await wipe_child(db, ctx.user, child, request)


@router.post("/admin/purge")
def admin_purge(
    request: Request,
    ctx: AuthContext = Depends(require_roles("admin")),
    _csrf: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
):
    counts = purge_expired(db)
    audit(db, request=request, actor=ctx.user, action="retention_purge_manual", new_value=counts)
    db.commit()
    return {"ok": True, "deleted": counts}
