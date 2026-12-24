"""Router nhiệm vụ thưởng giờ (/rewards & /device/rewards — F1 CÓ THÌ TỐT).

- Phụ huynh giao nhiệm vụ kèm số phút thưởng (5–120 phút).
- Trẻ đánh dấu đã hoàn thành (qua web /child-view hoặc Tray UI).
- Phụ huynh duyệt → server cộng phút thưởng vào ``policy.daily_reward_bonus``, ký HMAC,
  đẩy tín hiệu ``SYNC_POLICY`` qua WebSocket (< 5s), ghi sự kiện ``override_granted`` và audit log.
"""

from __future__ import annotations

import uuid
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Child, Device, Event, RewardTask, User, utcnow
from app.security import (
    AuthContext,
    encrypt_field,
    enforce_rate_limit,
    get_owned_child,
    owned_child_ids,
    require_auth,
    require_csrf,
    require_device,
    require_roles,
)
from app.services import (
    audit,
    grant_reward_bonus,
    notify_policy_sync,
    serialize_reward_task,
)

router = APIRouter(tags=["rewards"])


class RewardTaskIn(BaseModel):
    child_id: str
    title: str = Field(min_length=1, max_length=120)
    reward_minutes: int = Field(default=15, ge=5, le=120)


class RewardSubmitIn(BaseModel):
    note: str = Field(default="", max_length=300)


class RewardDecideIn(BaseModel):
    decision: Literal["approved", "rejected"]
    note: str = Field(default="", max_length=300)


def create_reward_task(
    db: Session, actor: User, child: Child, title: str, reward_minutes: int, request: Request
) -> dict[str, Any]:
    clean_title = title.strip()[:120]
    if not clean_title:
        raise HTTPException(422, "Tên nhiệm vụ không được rỗng.")
    mins = int(reward_minutes)
    if not 5 <= mins <= 120:
        raise HTTPException(422, "Phút thưởng phải trong khoảng 5–120.")
    task = RewardTask(
        child_id=child.id,
        title_enc=encrypt_field(clean_title, aad="reward.title"),
        reward_minutes=mins,
        created_by=actor.id,
    )
    db.add(task)
    db.flush()
    audit(
        db,
        request=request,
        actor=actor,
        action="reward_task_created",
        target_type="reward_task",
        target_id=task.id,
        child_id=child.id,
        new_value={"reward_minutes": mins},
    )
    db.commit()
    return serialize_reward_task(task)


def submit_reward_task(
    db: Session,
    *,
    task: RewardTask,
    note: str,
    actor: User | None,
    actor_label: str | None,
    request: Request,
) -> dict[str, Any]:
    claimed = db.execute(
        update(RewardTask)
        .where(RewardTask.id == task.id, RewardTask.status == "assigned")
        .values(status="submitted", submitted_at=utcnow())
    )
    if (claimed.rowcount or 0) != 1:
        db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "Nhiệm vụ này đã được báo hoàn thành hoặc xử lý.")
    db.refresh(task)
    clean_note = note.strip()[:300]
    task.child_note_enc = encrypt_field(clean_note, aad="reward.child_note") if clean_note else None
    audit(
        db,
        request=request,
        actor=actor,
        actor_label=actor_label,
        action="reward_task_submitted",
        target_type="reward_task",
        target_id=task.id,
        child_id=task.child_id,
        old_value={"status": "assigned"},
        new_value={"status": "submitted"},
    )
    db.commit()
    return serialize_reward_task(task)


async def decide_reward_task(
    db: Session, user: User, task: RewardTask, decision: str, note: str, request: Request
) -> dict[str, Any]:
    child = get_owned_child(db, user, task.child_id)
    old_status = task.status
    if old_status not in ("assigned", "submitted"):
        raise HTTPException(status.HTTP_409_CONFLICT, "Nhiệm vụ đã được xử lý.")
    claimed = db.execute(
        update(RewardTask)
        .where(RewardTask.id == task.id, RewardTask.status.in_(("assigned", "submitted")))
        .values(status=decision, decided_at=utcnow())
    )
    if (claimed.rowcount or 0) != 1:
        db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "Nhiệm vụ đã được xử lý.")
    db.refresh(task)
    clean_note = note.strip()[:300]
    task.parent_note_enc = encrypt_field(clean_note, aad="reward.parent_note") if clean_note else None
    effects: dict[str, Any] = {}
    if decision == "approved":
        doc = grant_reward_bonus(db, child=child, minutes=task.reward_minutes, actor=user)
        effects = {
            "granted_minutes": task.reward_minutes,
            "policy_version": doc["policy_version"],
            "daily_reward_bonus": doc.get("daily_reward_bonus"),
        }
        event_dev = next((d.id for d in child.devices if d.revoked_at is None), None)
        if event_dev:
            db.add(
                Event(
                    idempotency_key=str(uuid.uuid4()),
                    ts=utcnow(),
                    device_id=event_dev,
                    child_id=child.id,
                    type="override_granted",
                    subject="reward_task",
                    duration_sec=task.reward_minutes * 60,
                    policy_id=doc["policy_id"],
                )
            )
    audit(
        db,
        request=request,
        actor=user,
        action=f"reward_task_{decision}",
        target_type="reward_task",
        target_id=task.id,
        child_id=child.id,
        old_value={"status": old_status},
        new_value={"status": decision, **effects},
    )
    db.commit()
    if decision == "approved":
        await notify_policy_sync(child)
    out = serialize_reward_task(task)
    out["effects"] = effects
    return out


@router.get("/rewards")
def list_rewards(
    child_id: str | None = None,
    ctx: AuthContext = Depends(require_auth),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    ids = [get_owned_child(db, ctx.user, child_id).id] if child_id else owned_child_ids(db, ctx.user)
    rows = db.scalars(
        select(RewardTask)
        .where(RewardTask.child_id.in_(ids))
        .order_by(RewardTask.created_at.desc())
        .limit(100)
    ).all()
    return {"tasks": [serialize_reward_task(r) for r in rows]}


@router.post("/rewards", status_code=201)
def create_reward(
    body: RewardTaskIn,
    request: Request,
    ctx: AuthContext = Depends(require_roles("parent", "admin")),
    _csrf: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    child = get_owned_child(db, ctx.user, body.child_id)
    return create_reward_task(db, ctx.user, child, body.title, body.reward_minutes, request)


@router.post("/rewards/{task_id}/submit")
def submit_reward(
    task_id: str,
    body: RewardSubmitIn,
    request: Request,
    ctx: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    task = db.get(RewardTask, task_id)
    if task is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Không tìm thấy nhiệm vụ.")
    get_owned_child(db, ctx.user, task.child_id)
    return submit_reward_task(db, task=task, note=body.note, actor=ctx.user, actor_label=None, request=request)


@router.post("/rewards/{task_id}/decide")
async def decide_reward(
    task_id: str,
    body: RewardDecideIn,
    request: Request,
    ctx: AuthContext = Depends(require_roles("parent", "admin")),
    _csrf: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    task = db.get(RewardTask, task_id)
    if task is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Không tìm thấy nhiệm vụ.")
    return await decide_reward_task(db, ctx.user, task, body.decision, body.note, request)


@router.delete("/rewards/{task_id}")
def delete_reward(
    task_id: str,
    request: Request,
    ctx: AuthContext = Depends(require_roles("parent", "admin")),
    _csrf: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    task = db.get(RewardTask, task_id)
    if task is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Không tìm thấy nhiệm vụ.")
    get_owned_child(db, ctx.user, task.child_id)
    child_id = task.child_id
    # Xóa nguyên tử chỉ khi chưa ở trạng thái approved (chống race với lệnh duyệt song song)
    deleted = db.execute(
        delete(RewardTask).where(RewardTask.id == task_id, RewardTask.status != "approved")
    )
    if (deleted.rowcount or 0) != 1:
        db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "Không thể xóa nhiệm vụ đã duyệt thưởng giờ.")
    audit(
        db,
        request=request,
        actor=ctx.user,
        action="reward_task_deleted",
        target_type="reward_task",
        target_id=task_id,
        child_id=child_id,
    )
    db.commit()
    return {"ok": True}


@router.get("/device/rewards")
def list_device_rewards(
    device: Device = Depends(require_device),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    rows = db.scalars(
        select(RewardTask)
        .where(RewardTask.child_id == device.child_id)
        .order_by(RewardTask.created_at.desc())
        .limit(50)
    ).all()
    return {"tasks": [serialize_reward_task(r) for r in rows]}


@router.post("/device/rewards/{task_id}/submit")
def submit_device_reward(
    task_id: str,
    body: RewardSubmitIn,
    request: Request,
    device: Device = Depends(require_device),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    enforce_rate_limit(request, f"rew:{device.id}", 10)
    task = db.scalar(
        select(RewardTask).where(RewardTask.id == task_id, RewardTask.child_id == device.child_id)
    )
    if task is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Không tìm thấy nhiệm vụ.")
    return submit_reward_task(
        db,
        task=task,
        note=body.note,
        actor=None,
        actor_label=f"agent:{device.id}",
        request=request,
    )
