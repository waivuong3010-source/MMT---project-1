"""Nghiệp vụ dùng chung giữa các router: chính sách, audit, lệnh khẩn, báo cáo, xóa dữ liệu."""

from __future__ import annotations

import asyncio
import json
import logging
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlsplit

from fastapi import HTTPException, Request, WebSocket
from sqlalchemy import delete, func, select, update
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import (
    COMMAND_ACTIONS,
    AuditLog,
    Child,
    ChildRequest,
    DailyUsage,
    Device,
    DeviceToken,
    DomainCategory,
    EnrollCode,
    Event,
    PendingCommand,
    Policy,
    User,
    WebSession,
    new_id,
    utcnow,
)
from app.security import client_ip, decrypt_field, iso, sign_policy

logger = logging.getLogger("ogk.services")

# ---------------------------------------------------------------------------
# Hằng số chính sách
# ---------------------------------------------------------------------------
# NT6 — miễn chặn vĩnh viễn (siêu tập của DEFAULT_PERMANENT_WHITELIST phía agent)
PERMANENT_WHITELIST: tuple[str, ...] = (
    "111.gov.vn",
    "tongdai111.vn",
    "chinhphu.vn",
    "moet.gov.vn",
    "vnedu.vn",
    "hcm.edu.vn",
    "hanoi.edu.vn",
    "csdl.moet.gov.vn",
    "bocongan.gov.vn",
    "moh.gov.vn",
)

# 6 nhóm phân loại bắt buộc (F2) + nhãn phụ dashboard dùng làm "nhóm chặn"
CATEGORIES: tuple[str, ...] = (
    "education",
    "entertainment",
    "social",
    "games",
    "adult_sim",       # Không phù hợp lứa tuổi (chỉ dùng tên miền mô phỏng trung tính)
    "uncategorized",
)
TAGS: tuple[str, ...] = ("gambling_sim", "doh_bypass", "nt6_permanent", "safesearch")
BLOCKABLE_GROUPS: frozenset[str] = frozenset(CATEGORIES) | {"gambling_sim", "doh_bypass"}

# Chính sách mặc định cho trẻ 6–11 tuổi
DEFAULT_BLOCKED_GROUPS_6_11: tuple[str, ...] = (
    "adult_sim",
    "social",
    "games",
    "gambling_sim",
    "doh_bypass",
)

AGE_GROUPS = ("6-11", "12-15")  # sản phẩm chỉ dành cho trẻ dưới 16 tuổi
POLICY_FIELDS_EDITABLE = {
    "age_group",
    "daily_quota_weekday_min",
    "daily_quota_weekend_min",
    "schedule_matrix_7x48",
    "blocked_apps",
    "allowed_apps",
    "blocked_categories",
    "custom_blocked_domains",
    "allowed_domains",
    "safesearch_enforced",
    "offline_grace_days",
    "offline_fallback",
}

_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
# Hậu tố 2 cấp phổ biến ở VN và quốc tế để rút gọn về "tên miền cấp hai" (F3)
_MULTI_PART_SUFFIXES = {
    "com.vn", "edu.vn", "gov.vn", "net.vn", "org.vn", "ac.vn", "info.vn", "name.vn",
    "health.vn", "int.vn", "biz.vn", "pro.vn",
    "co.uk", "ac.uk", "gov.uk", "org.uk", "com.au", "edu.au", "co.jp", "com.sg", "edu.sg",
    "org.in", "co.in", "ac.in", "edu.in", "gov.in", "com.br", "co.kr", "or.kr", "com.cn", "edu.cn",
    "com.tw", "edu.tw", "co.th", "ac.th", "com.my", "edu.my", "com.ph", "co.id", "ac.id", "co.nz",
    "github.io", "gitlab.io", "blogspot.com", "web.app", "firebaseapp.com", "herokuapp.com",
    "vercel.app", "netlify.app", "pages.dev", "azurewebsites.net", "cloudfront.net",
}


# ---------------------------------------------------------------------------
# Thời gian
# ---------------------------------------------------------------------------
def local_now(now_utc: datetime | None = None) -> datetime:
    now_utc = now_utc or utcnow()
    return now_utc + timedelta(minutes=get_settings().tz_offset_min)


def local_day(now_utc: datetime | None = None) -> str:
    return local_now(now_utc).strftime("%Y-%m-%d")


def usage_day(now_utc: datetime | None = None) -> str:
    """Ngày của bộ đếm thời lượng trên agent (agent reset ``used_seconds_today`` lúc 0h UTC).

    DailyUsage phải dùng CÙNG mốc ngày với bộ đếm, nếu không khoảng 0h–7h giờ VN sẽ
    "thừa kế" toàn bộ tổng của hôm trước (đếm trùng).
    """
    return (now_utc or utcnow()).strftime("%Y-%m-%d")


def parse_ts(raw: Any) -> datetime:
    """Nhận ISO-8601 (có/không 'Z') hoặc epoch giây; trả về UTC naive.

    Mọi đầu vào lỗi/tràn số (NaN, 1e20, năm 9999 lệch múi giờ...) đều thành ValueError.
    """
    try:
        if isinstance(raw, bool):
            raise ValueError("ts không được là bool")
        if isinstance(raw, (int, float)):
            dt = datetime.fromtimestamp(float(raw), tz=timezone.utc).replace(tzinfo=None)
        else:
            text = str(raw).strip()
            if text.endswith("Z"):
                text = text[:-1] + "+00:00"
            dt = datetime.fromisoformat(text)
            if dt.tzinfo is not None:
                dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    except (TypeError, ValueError, OverflowError, OSError) as exc:
        raise ValueError(f"ts không hợp lệ: {raw!r}"[:120]) from exc
    return dt


# ---------------------------------------------------------------------------
# Chuẩn hóa dữ liệu theo nguyên tắc tối thiểu (NT2)
# ---------------------------------------------------------------------------
def normalize_domain(raw: str) -> str:
    """Lấy hostname từ chuỗi bất kỳ (kể cả URL đầy đủ) — không bao giờ giữ path/query."""
    text = str(raw).strip().lower()
    if "://" in text:
        text = urlsplit(text).hostname or ""
    text = text.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    text = text.split("@")[-1].split(":", 1)[0]
    return text.strip(".")


def is_valid_domain(domain: str) -> bool:
    return bool(_DOMAIN_RE.match(domain))


def second_level_domain(raw: str) -> str:
    """Rút gọn về tên miền cấp hai: 'www.m.youtube.com/watch?v=1' → 'youtube.com'."""
    host = normalize_domain(raw)
    labels = [p for p in host.split(".") if p]
    if len(labels) <= 2:
        return ".".join(labels)
    last_two = ".".join(labels[-2:])
    if last_two in _MULTI_PART_SUFFIXES:
        return ".".join(labels[-3:])
    return last_two


def normalize_app_name(raw: str) -> str:
    """Chỉ giữ tên tệp thực thi (bỏ đường dẫn có thể chứa tên người dùng Windows)."""
    name = str(raw).strip().replace("\\", "/").rsplit("/", 1)[-1]
    return name.lower()[:128]


def minimize_subject(event_type: str, subject: str) -> str:
    if event_type in ("app_start", "app_stop", "blocked_app"):
        return normalize_app_name(subject)
    if event_type in ("domain_query", "blocked_domain"):
        return second_level_domain(subject)
    # quota_warning / locked / unlock_request / override_granted: nhãn ngắn, cắt độ dài
    return str(subject).strip()[:64]


# ---------------------------------------------------------------------------
# Audit log (F4, NT5)
# ---------------------------------------------------------------------------
def _to_text(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        return value
    return json.dumps(value, ensure_ascii=False, sort_keys=True)


def audit(
    db: Session,
    *,
    request: Request | None,
    actor: User | None,
    action: str,
    target_type: str | None = None,
    target_id: str | None = None,
    child_id: str | None = None,
    old_value: Any = None,
    new_value: Any = None,
    actor_label: str | None = None,
    ip: str | None = None,
) -> AuditLog:
    entry = AuditLog(
        actor_user_id=actor.id if actor else None,
        actor_label=actor_label or (actor.username if actor else "system"),
        ip=ip or (client_ip(request) if request is not None else None),
        action=action,
        target_type=target_type,
        target_id=target_id,
        child_id=child_id,
        old_value=_to_text(old_value),
        new_value=_to_text(new_value),
    )
    db.add(entry)
    return entry


def describe_audit(entry: AuditLog) -> str:
    """Câu mô tả ngắn cho dashboard (cột 'Thao tác')."""
    text = entry.action
    if entry.old_value is not None or entry.new_value is not None:
        old = (entry.old_value or "∅")[:120]
        new = (entry.new_value or "∅")[:120]
        text += f": {old} → {new}"
    return text


def serialize_audit(entry: AuditLog) -> dict[str, Any]:
    return {
        "id": entry.id,
        "ts": iso(entry.ts),
        "actor": entry.actor_label,
        "ip": entry.ip,
        "action": describe_audit(entry),
        "action_code": entry.action,
        "target_type": entry.target_type,
        "target_id": entry.target_id,
        "child_id": entry.child_id,
        "old_value": entry.old_value,
        "new_value": entry.new_value,
    }


# ---------------------------------------------------------------------------
# Chính sách: mặc định, kiểm tra hợp lệ, ký HMAC & phát hành
# ---------------------------------------------------------------------------
def default_schedule_matrix() -> list[list[int]]:
    """Mặc định 6–11 tuổi: cho phép 07:00–21:00 mọi ngày (ô 14..41)."""
    return [[1 if 14 <= slot <= 41 else 0 for slot in range(48)] for _ in range(7)]


def default_policy_body(child: Child, policy_id: str) -> dict[str, Any]:
    return {
        "policy_id": policy_id,
        "policy_version": 1,
        "child_id": child.id,
        "age_group": child.age_group or "6-11",
        "daily_quota_weekday_min": 90,
        "daily_quota_weekend_min": 120,
        "schedule_matrix_7x48": default_schedule_matrix(),
        "blocked_apps": [],
        "allowed_apps": [],
        "blocked_categories": sorted(DEFAULT_BLOCKED_GROUPS_6_11),
        "custom_blocked_domains": [],
        "allowed_domains": [],
        "permanent_whitelist_domains": sorted(PERMANENT_WHITELIST),
        "safesearch_enforced": True,
        "offline_grace_days": 3,
        "offline_fallback": "fail-open",
    }


_BOOL_STR = {"true": True, "1": True, "on": True, "false": False, "0": False, "off": False}


def domain_overlaps(domain: str, others: set[str]) -> bool:
    """True nếu ``domain`` trùng, là tên miền con, hoặc là tên miền cha của một phần tử ``others``."""
    return any(domain == o or domain.endswith("." + o) or o.endswith("." + domain) for o in others)


def resolve_category_domains(db: Session, groups: list[str], whitelist: set[str]) -> list[str]:
    """Danh sách tên miền thuộc các nhóm bị chặn (agent nạp vào DNS proxy)."""
    if not groups:
        return []
    rows = db.scalars(
        select(DomainCategory.domain).where(
            (DomainCategory.category.in_(groups)) | (DomainCategory.tag.in_(groups))
        )
    ).all()
    return sorted({d for d in rows if not domain_overlaps(d, whitelist)})


def _nt6_set(db: Session) -> set[str]:
    extra = db.scalars(
        select(DomainCategory.domain).where(DomainCategory.tag == "nt6_permanent")
    ).all()
    return set(PERMANENT_WHITELIST) | set(extra)


def build_signed_document(db: Session, body: dict[str, Any]) -> dict[str, Any]:
    """Thêm danh sách tên miền theo nhóm + thời điểm phát hành rồi ký HMAC-SHA256."""
    doc = dict(body)
    whitelist = set(doc.get("permanent_whitelist_domains", [])) | _nt6_set(db)
    doc["permanent_whitelist_domains"] = sorted(whitelist)
    # allowed_domains: ngoại lệ phụ huynh duyệt (vd. sau yêu cầu "chặn nhầm" của trẻ)
    allowed = set(doc.get("allowed_domains", []))
    doc["category_blocked_domains"] = resolve_category_domains(
        db, list(doc.get("blocked_categories", [])), whitelist | allowed
    )
    doc["issued_at"] = iso(utcnow())
    doc["signature_hmac"] = sign_policy(doc)
    return doc


def _bad(msg: str) -> HTTPException:
    return HTTPException(422, msg)


def validate_policy_changes(db: Session, changes: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    """Kiểm tra & chuẩn hóa thay đổi chính sách. Không cho phép sửa trường do server quản lý."""
    unknown = set(changes) - POLICY_FIELDS_EDITABLE
    if unknown:
        raise _bad(f"Trường không được phép sửa: {', '.join(sorted(unknown))}")

    out = dict(current)
    if "age_group" in changes:
        if changes["age_group"] not in AGE_GROUPS:
            raise _bad("age_group phải thuộc " + ", ".join(AGE_GROUPS))
        out["age_group"] = changes["age_group"]

    for key in ("daily_quota_weekday_min", "daily_quota_weekend_min"):
        if key in changes:
            try:
                val = int(changes[key])
            except (TypeError, ValueError) as exc:
                raise _bad(f"{key} phải là số nguyên") from exc
            if not 0 <= val <= 24 * 60:
                raise _bad(f"{key} phải trong khoảng 0–1440 phút")
            out[key] = val

    if "schedule_matrix_7x48" in changes:
        matrix = changes["schedule_matrix_7x48"]
        if not isinstance(matrix, list) or len(matrix) != 7:
            raise _bad("schedule_matrix_7x48 phải có đúng 7 hàng (T2–CN)")
        cleaned = []
        for row in matrix:
            if not isinstance(row, list) or len(row) != 48:
                raise _bad("Mỗi hàng của schedule_matrix_7x48 phải có đúng 48 ô (30 phút/ô)")
            if any(c not in (0, 1) or isinstance(c, float) for c in row):
                raise _bad("Mỗi ô của schedule_matrix_7x48 phải là 0 hoặc 1")
            cleaned.append([1 if c else 0 for c in row])
        out["schedule_matrix_7x48"] = cleaned

    for key in ("blocked_apps", "allowed_apps"):
        if key in changes:
            apps = changes[key]
            if not isinstance(apps, list):
                raise _bad(f"{key} phải là danh sách")
            cleaned_apps = []
            for app in apps:
                if not isinstance(app, dict):
                    raise _bad(f"Mỗi phần tử {key} phải là object {{name, sha256}}")
                name = normalize_app_name(app.get("name", ""))
                digest = str(app.get("sha256", "")).strip().lower()
                if not name:
                    raise _bad("Thiếu tên tiến trình")
                if digest and not _SHA256_RE.match(digest):
                    raise _bad(f"SHA-256 không hợp lệ cho {name}")
                if key == "blocked_apps" and not digest:
                    raise _bad(f"Ứng dụng chặn {name} phải kèm SHA-256 (F2)")
                cleaned_apps.append({"name": name, "sha256": digest})
            out[key] = cleaned_apps

    if "blocked_categories" in changes:
        groups = changes["blocked_categories"]
        if not isinstance(groups, list) or any(g not in BLOCKABLE_GROUPS for g in groups):
            raise _bad("blocked_categories chỉ nhận: " + ", ".join(sorted(BLOCKABLE_GROUPS)))
        if "education" in groups:
            raise _bad("Không được chặn toàn bộ nhóm giáo dục (giữ 0 dương tính giả).")
        out["blocked_categories"] = sorted(set(groups))

    if "custom_blocked_domains" in changes:
        domains = changes["custom_blocked_domains"]
        if not isinstance(domains, list):
            raise _bad("custom_blocked_domains phải là danh sách")
        nt6 = _nt6_set(db) | set(current.get("permanent_whitelist_domains", []))
        cleaned_domains: set[str] = set()
        for raw in domains:
            d = normalize_domain(raw)
            if not d:
                continue
            if not is_valid_domain(d):
                raise _bad(f"Tên miền không hợp lệ: {raw}")
            if any(d == w or d.endswith("." + w) or w.endswith("." + d) for w in nt6):
                # NT6: không bao giờ được chặn danh sách miễn chặn vĩnh viễn
                raise _bad(f"{d} thuộc danh sách miễn chặn vĩnh viễn (NT6), không thể chặn.")
            cleaned_domains.add(d)
        out["custom_blocked_domains"] = sorted(cleaned_domains)

    if "allowed_domains" in changes:
        allowed_raw = changes["allowed_domains"]
        if not isinstance(allowed_raw, list):
            raise _bad("allowed_domains phải là danh sách")
        allowed_clean = {normalize_domain(d) for d in allowed_raw if normalize_domain(d)}
        bad = [d for d in allowed_clean if not is_valid_domain(d)]
        if bad:
            raise _bad(f"Tên miền không hợp lệ: {bad[0]}")
        out["allowed_domains"] = sorted(allowed_clean)
        # Agent chặn theo hậu tố và không đọc allowed_domains → phải gỡ mọi mục chặn còn "phủ" lên
        # tên miền được phép (cùng tên, tên miền con, hoặc tên miền cha), nếu không duyệt xong vẫn bị chặn.
        out["custom_blocked_domains"] = [
            d for d in out.get("custom_blocked_domains", []) if not domain_overlaps(d, allowed_clean)
        ]

    if "custom_blocked_domains" in changes and "allowed_domains" not in changes:
        # Phụ huynh chủ động chặn lại một tên miền từng được phép → bỏ khỏi allowed_domains
        newly = set(out["custom_blocked_domains"]) - set(current.get("custom_blocked_domains", []))
        out["allowed_domains"] = [a for a in out.get("allowed_domains", []) if not domain_overlaps(a, newly)]

    if "safesearch_enforced" in changes:
        val = changes["safesearch_enforced"]
        if isinstance(val, str) and val.strip().lower() in _BOOL_STR:
            val = _BOOL_STR[val.strip().lower()]
        if not isinstance(val, bool):
            raise _bad("safesearch_enforced phải là true/false")
        out["safesearch_enforced"] = val

    if "offline_grace_days" in changes:
        try:
            days = int(changes["offline_grace_days"])
        except (TypeError, ValueError) as exc:
            raise _bad("offline_grace_days phải là số nguyên") from exc
        if not 1 <= days <= 30:
            raise _bad("offline_grace_days phải trong khoảng 1–30")
        out["offline_grace_days"] = days

    if "offline_fallback" in changes:
        if changes["offline_fallback"] not in ("fail-open", "fail-closed"):
            raise _bad("offline_fallback phải là fail-open hoặc fail-closed")
        out["offline_fallback"] = changes["offline_fallback"]

    return out


def get_or_create_policy(db: Session, child: Child) -> Policy:
    pol = db.scalar(select(Policy).where(Policy.child_id == child.id))
    if pol is not None:
        return pol
    pol_id = new_id("pol")
    body = default_policy_body(child, pol_id)
    doc = build_signed_document(db, body)
    pol = Policy(
        id=pol_id,
        child_id=child.id,
        version=1,
        body_json=json.dumps(body, ensure_ascii=False),
        signature_hmac=doc["signature_hmac"],
    )
    db.add(pol)
    db.flush()
    return pol


def policy_body(pol: Policy) -> dict[str, Any]:
    return json.loads(pol.body_json)


def signed_policy_document(db: Session, pol: Policy) -> dict[str, Any]:
    """Tài liệu chính sách gửi cho agent (luôn ký lại để danh sách nhóm mới nhất)."""
    return build_signed_document(db, policy_body(pol))


def publish_policy(
    db: Session,
    *,
    child: Child,
    changes: dict[str, Any],
    actor: User,
    request: Request | None,
) -> dict[str, Any]:
    pol = get_or_create_policy(db, child)
    current = policy_body(pol)
    updated = validate_policy_changes(db, changes, current)
    def _norm(key: str, value: Any) -> Any:
        # Danh sách nhóm/tên miền là tập hợp: khác thứ tự không phải là thay đổi
        if key in ("blocked_categories", "custom_blocked_domains", "allowed_domains") and isinstance(value, list):
            return sorted(value)
        return value

    changed = [k for k in updated if _norm(k, current.get(k)) != _norm(k, updated.get(k))]
    if not changed:
        # Không có thay đổi thực sự → không tăng phiên bản, không ghi audit
        db.commit()
        return signed_policy_document(db, pol)
    diff_old = {k: current.get(k) for k in changed}
    diff_new = {k: updated.get(k) for k in changed}
    # Ma trận 7x48 quá dài cho audit: rút gọn thành số ô cho phép
    for d in (diff_old, diff_new):
        if "schedule_matrix_7x48" in d and isinstance(d["schedule_matrix_7x48"], list):
            d["schedule_matrix_7x48"] = f"{sum(map(sum, d['schedule_matrix_7x48']))}/336 ô cho phép"

    pol.version = int(current.get("policy_version", pol.version)) + 1
    updated["policy_version"] = pol.version
    updated["policy_id"] = pol.id
    updated["child_id"] = child.id
    pol.body_json = json.dumps(updated, ensure_ascii=False)
    doc = build_signed_document(db, updated)
    pol.signature_hmac = doc["signature_hmac"]
    pol.updated_at = utcnow()
    pol.updated_by = actor.id
    if "age_group" in changes:
        child.age_group = updated["age_group"]

    audit(
        db,
        request=request,
        actor=actor,
        action=f"policy_update v{pol.version - 1}->v{pol.version}",
        target_type="policy",
        target_id=pol.id,
        child_id=child.id,
        old_value=diff_old or None,
        new_value=diff_new or None,
    )
    db.commit()
    return doc


# ---------------------------------------------------------------------------
# Lệnh khẩn qua WebSocket (< 5 giây) + dự phòng qua heartbeat
# ---------------------------------------------------------------------------
class CommandHub:
    """Quản lý kết nối WebSocket của agent, đẩy lệnh khẩn ngay khi phụ huynh bấm."""

    def __init__(self) -> None:
        self._conns: dict[str, set[WebSocket]] = defaultdict(set)
        self._lock = asyncio.Lock()

    async def register(self, device_id: str, ws: WebSocket) -> None:
        async with self._lock:
            self._conns[device_id].add(ws)

    async def unregister(self, device_id: str, ws: WebSocket) -> None:
        async with self._lock:
            self._conns[device_id].discard(ws)
            if not self._conns[device_id]:
                self._conns.pop(device_id, None)

    def is_online(self, device_id: str) -> bool:
        return bool(self._conns.get(device_id))

    async def send(self, device_id: str, message: dict[str, Any]) -> bool:
        conns = list(self._conns.get(device_id, ()))
        delivered = False
        for ws in conns:
            try:
                await ws.send_json(message)
                delivered = True
            except Exception:  # kết nối chết — dọn dẹp
                await self.unregister(device_id, ws)
        return delivered

    async def close_device(self, device_id: str, code: int = 4401) -> None:
        for ws in list(self._conns.get(device_id, ())):
            try:
                await ws.close(code=code)
            except Exception:
                pass
            await self.unregister(device_id, ws)


command_hub = CommandHub()


def command_message(cmd: PendingCommand) -> dict[str, Any]:
    return {"command_id": cmd.id, "action": cmd.action, "issued_at": iso(cmd.created_at)}


async def dispatch_command(
    db: Session, device: Device, action: str, actor: User | None
) -> PendingCommand:
    if action not in COMMAND_ACTIONS:
        raise _bad("Lệnh không hợp lệ. Chỉ nhận: " + ", ".join(COMMAND_ACTIONS))
    cmd = PendingCommand(device_id=device.id, action=action, created_by=actor.id if actor else None)
    db.add(cmd)
    db.commit()
    if command_hub.is_online(device.id) and claim_command(db, cmd.id):
        # Đã "giành" lệnh (delivered_at) TRƯỚC khi gửi → heartbeat chạy song song không giao trùng
        if not await command_hub.send(device.id, command_message(cmd)):
            release_command(db, cmd.id)  # gửi thất bại → trả lại hàng đợi cho heartbeat
    db.refresh(cmd)
    return cmd


def claim_command(db: Session, command_id: str) -> bool:
    """Đánh dấu đã giao một cách nguyên tử (UPDATE ... WHERE delivered_at IS NULL)."""
    res = db.execute(
        update(PendingCommand)
        .where(PendingCommand.id == command_id, PendingCommand.delivered_at.is_(None))
        .values(delivered_at=utcnow())
    )
    db.commit()
    return (res.rowcount or 0) == 1


def release_command(db: Session, command_id: str) -> None:
    db.execute(update(PendingCommand).where(PendingCommand.id == command_id).values(delivered_at=None))
    db.commit()


TIME_BOUND_ACTIONS = {"LOCK_NOW", "UNLOCK_NOW", "ADD_15_MIN"}
TIME_COMMAND_TTL_HOURS = 12


def take_pending_commands(db: Session, device: Device) -> list[dict[str, Any]]:
    rows = db.scalars(
        select(PendingCommand)
        .where(PendingCommand.device_id == device.id, PendingCommand.delivered_at.is_(None))
        .order_by(PendingCommand.created_at)
    ).all()
    out = []
    stale_before = utcnow() - timedelta(hours=TIME_COMMAND_TTL_HOURS)
    for cmd in rows:
        if cmd.action in TIME_BOUND_ACTIONS and cmd.created_at < stale_before:
            # Lệnh khóa/mở/+15 phút chỉ có nghĩa trong ngày: hết hạn thì bỏ, không giao muộn
            claim_command(db, cmd.id)
            continue
        if claim_command(db, cmd.id):  # bỏ qua lệnh vừa được WebSocket giành mất
            out.append(command_message(cmd))
    return out


# ---------------------------------------------------------------------------
# Báo cáo (F3)
# ---------------------------------------------------------------------------
WEEKDAY_LABELS = ("T2", "T3", "T4", "T5", "T6", "T7", "CN")


def build_report(db: Session, child_id: str, days: int = 7) -> dict[str, Any]:
    days = max(1, min(days, get_settings().retention_days))
    today_local = local_now().date()
    start_local = today_local - timedelta(days=days - 1)
    start_utc = datetime.combine(start_local, datetime.min.time()) - timedelta(
        minutes=get_settings().tz_offset_min
    )

    usage_rows = db.execute(
        select(DailyUsage.day, func.sum(DailyUsage.used_seconds))
        .where(DailyUsage.child_id == child_id, DailyUsage.day >= start_local.isoformat())
        .group_by(DailyUsage.day)
    ).all()
    usage_map = {day: int(sec or 0) for day, sec in usage_rows}
    daily_usage = []
    for i in range(days):
        d = start_local + timedelta(days=i)
        label = WEEKDAY_LABELS[d.weekday()] if days <= 7 else d.strftime("%d/%m")
        daily_usage.append(
            {"date": d.isoformat(), "label": label, "minutes": round(usage_map.get(d.isoformat(), 0) / 60)}
        )

    events = db.execute(
        select(Event.type, Event.subject, Event.duration_sec).where(
            Event.child_id == child_id, Event.ts >= start_utc
        )
    ).all()
    app_minutes: Counter[str] = Counter()
    domain_counts: Counter[str] = Counter()
    blocked_count = 0
    by_type: Counter[str] = Counter()
    for etype, subject, duration in events:
        by_type[etype] += 1
        if etype in ("app_stop", "app_start") and duration:
            app_minutes[subject] += int(duration)
        if etype in ("domain_query", "blocked_domain"):
            domain_counts[subject] += 1
        if etype in ("blocked_app", "blocked_domain"):
            blocked_count += 1

    req_rows = db.scalars(
        select(ChildRequest)
        .where(ChildRequest.child_id == child_id)
        .order_by(ChildRequest.created_at.desc())
        .limit(50)
    ).all()

    max_daily = max([d["minutes"] for d in daily_usage] + [1])
    return {
        "child_id": child_id,
        "range_days": days,
        "from": start_local.isoformat(),
        "to": today_local.isoformat(),
        "daily_usage": daily_usage,
        "max_daily_minutes": max_daily,
        "weekly_total_minutes": sum(d["minutes"] for d in daily_usage),
        "top_apps": [
            {"subject": s, "minutes": round(sec / 60)} for s, sec in app_minutes.most_common(10)
        ],
        "top_domains": [{"subject": s, "count": c} for s, c in domain_counts.most_common(10)],
        "blocked_count": blocked_count,
        "events_by_type": dict(by_type),
        "requests": [serialize_request(r) for r in req_rows],
    }


def serialize_request(r: ChildRequest) -> dict[str, Any]:
    return {
        "id": r.id,
        "child_id": r.child_id,
        "device_id": r.device_id,
        "kind": r.kind,
        "requested_minutes": r.requested_minutes,
        "subject": r.subject,
        "reason": safe_decrypt(r.reason_enc, "request.reason") if r.reason_enc else "",
        "status": r.status,
        "parent_note": safe_decrypt(r.parent_note_enc, "request.note") if r.parent_note_enc else "",
        "ts": iso(r.created_at),
        "decided_at": iso(r.decided_at),
    }


UNDECRYPTABLE = "[không giải mã được]"


def safe_decrypt(token: str | None, aad: str) -> str | None:
    """Giải mã AES-GCM; khóa sai/dữ liệu bị sửa → placeholder thay vì lỗi 500 cho cả trang."""
    try:
        return decrypt_field(token, aad=aad)
    except Exception:  # InvalidTag, ValueError (định dạng), binascii.Error
        logger.warning("Không giải mã được trường %s (sai OGK_AES_KEY hoặc dữ liệu bị sửa).", aad)
        return UNDECRYPTABLE


def child_display_name(child: Child) -> str:
    return safe_decrypt(child.display_name_enc, "child.name") or child.id


def serialize_device(device: Device) -> dict[str, Any]:
    online = command_hub.is_online(device.id) or (
        device.last_heartbeat_at is not None
        and utcnow() - device.last_heartbeat_at < timedelta(seconds=3 * get_settings().heartbeat_interval_sec)
    )
    return {
        "device_id": device.id,
        "child_id": device.child_id,
        "name": device.name,
        "online": bool(online) and device.revoked_at is None,
        "policy_version": device.last_policy_version,
        "last_heartbeat": iso(device.last_heartbeat_at),
        "used_seconds_today": device.used_seconds_today,
        "is_locked": device.is_locked,
        "clock_skew_sec": device.clock_skew_sec,
        "revoked": device.revoked_at is not None,
        "enrolled_at": iso(device.enrolled_at),
    }


def today_used_minutes(db: Session, child_id: str) -> int:
    sec = db.scalar(
        select(func.coalesce(func.sum(DailyUsage.used_seconds), 0)).where(
            DailyUsage.child_id == child_id, DailyUsage.day == usage_day()
        )
    )
    return round(int(sec or 0) / 60)


# ---------------------------------------------------------------------------
# Xóa dữ liệu: theo yêu cầu phụ huynh & tự động sau 90 ngày (F3)
# ---------------------------------------------------------------------------
def wipe_child_activity(db: Session, child_id: str) -> dict[str, int]:
    """Xóa toàn bộ dữ liệu hoạt động của trẻ trên server.

    Giữ lại: hồ sơ trẻ, thiết bị, chính sách (cấu hình của phụ huynh) và audit log
    (ghi hành động của *phụ huynh*, cần cho chống chối bỏ — tự xóa sau audit_retention_days).
    """
    counts = {
        "events": db.execute(delete(Event).where(Event.child_id == child_id)).rowcount or 0,
        "daily_usage": db.execute(delete(DailyUsage).where(DailyUsage.child_id == child_id)).rowcount
        or 0,
        "requests": db.execute(delete(ChildRequest).where(ChildRequest.child_id == child_id)).rowcount
        or 0,
    }
    for dev in db.scalars(select(Device).where(Device.child_id == child_id)):
        dev.used_seconds_today = 0
    return counts


def purge_expired(db: Session, now: datetime | None = None) -> dict[str, int]:
    """Tác vụ định kỳ: xóa dữ liệu quá hạn lưu trữ & dọn bí mật hết hạn."""
    settings = get_settings()
    now = now or utcnow()
    cutoff = now - timedelta(days=settings.retention_days)
    audit_cutoff = now - timedelta(days=settings.audit_retention_days)
    cutoff_day = (local_now(now) - timedelta(days=settings.retention_days)).strftime("%Y-%m-%d")
    counts = {
        "events": db.execute(delete(Event).where(Event.ts < cutoff)).rowcount or 0,
        "daily_usage": db.execute(delete(DailyUsage).where(DailyUsage.day < cutoff_day)).rowcount or 0,
        "requests": db.execute(delete(ChildRequest).where(ChildRequest.created_at < cutoff)).rowcount
        or 0,
        "audit_logs": db.execute(delete(AuditLog).where(AuditLog.ts < audit_cutoff)).rowcount or 0,
        "commands": db.execute(
            # chỉ dọn lệnh ĐÃ giao: lệnh WIPE_LOCAL_DATA chưa giao phải chờ máy trẻ online lại
            delete(PendingCommand).where(
                PendingCommand.created_at < now - timedelta(days=7), PendingCommand.delivered_at.is_not(None)
            )
        ).rowcount
        or 0,
        "enroll_codes": db.execute(delete(EnrollCode).where(EnrollCode.expires_at < now)).rowcount or 0,
        "device_tokens": db.execute(delete(DeviceToken).where(DeviceToken.expires_at < now)).rowcount
        or 0,
        "web_sessions": db.execute(delete(WebSession).where(WebSession.expires_at < now)).rowcount or 0,
    }
    db.commit()
    return counts
