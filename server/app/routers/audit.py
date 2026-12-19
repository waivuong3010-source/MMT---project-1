"""Router nhật ký kiểm toán (/audit) cho cả phụ huynh và trẻ (NT5).

- parent     : nhật ký liên quan tới các con của mình + hành động của chính mình.
- child-view : nhật ký thay đổi luật liên quan tới chính em (minh bạch hai chiều).
- admin      : toàn bộ.
Lọc quyền nằm ngay trong câu truy vấn (chống IDOR), không chỉ ẩn trên giao diện.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import AuditLog, User
from app.security import AuthContext, get_owned_child, owned_child_ids, require_auth, require_roles
from app.services import serialize_audit, verify_audit_chain

router = APIRouter(tags=["audit"])

# Hành động hiển thị cho trẻ: thay đổi luật & quyết định của phụ huynh (không cần login/logout)
CHILD_VISIBLE_PREFIXES = (
    "policy_update",
    "parent_pause_",
    "reward_task_",
    "command_",
    "request_",
    "device_",
    "child_data_wiped",
    "enroll_code_created",
    "uninstall_",
)


def audit_query(db: Session, user: User, child_id: str | None, limit: int):
    stmt = select(AuditLog)
    if child_id:
        get_owned_child(db, user, child_id)  # 404 nếu không có quyền
        stmt = stmt.where(AuditLog.child_id == child_id)
    elif user.role == "parent":
        stmt = stmt.where(
            or_(AuditLog.child_id.in_(owned_child_ids(db, user)), AuditLog.actor_user_id == user.id)
        )
    elif user.role == "child-view":
        stmt = stmt.where(AuditLog.child_id == user.child_id)

    if user.role == "child-view":
        stmt = stmt.where(or_(*[AuditLog.action.startswith(p) for p in CHILD_VISIBLE_PREFIXES]))
    return stmt.order_by(AuditLog.ts.desc(), AuditLog.id.desc()).limit(limit)


@router.get("/audit")
def list_audit(
    child_id: str | None = None,
    limit: int = Query(100, ge=1, le=500),
    ctx: AuthContext = Depends(require_auth),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    rows = db.scalars(audit_query(db, ctx.user, child_id, limit)).all()
    out = [serialize_audit(r) for r in rows]
    if ctx.role == "child-view":
        for r in out:
            r["ip"] = None  # trẻ thấy ai/lúc nào/đổi gì, không cần IP của phụ huynh
    return {"audit_logs": out}


@router.get("/audit/verify")
def verify_audit(
    _ctx: AuthContext = Depends(require_roles("parent", "admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Kiểm chứng tính toàn vẹn chuỗi băm SHA-256 của bảng audit_logs (F5)."""
    return verify_audit_chain(db)
