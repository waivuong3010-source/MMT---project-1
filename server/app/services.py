"""Nghiệp vụ dùng chung giữa các router: chính sách, audit, lệnh khẩn, báo cáo, xóa dữ liệu."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import posixpath
import re
import threading
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import unquote, urlsplit

from fastapi import HTTPException, Request, WebSocket
from sqlalchemy import delete, func, select, update
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import (
    COMMAND_ACTIONS,
    AuditLog,
    Child,
    ChildRequest,
    DailyAppGroupUsage,
    DailyUsage,
    Device,
    DeviceToken,
    DomainCategory,
    EnrollCode,
    Event,
    PendingCommand,
    Policy,
    RewardTask,
    SystemMeta,
    User,
    WebSession,
    new_id,
    utcnow,
)
from app.security import client_ip, decrypt_field, iso, sign_policy, tokens_equal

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
    "app_group_budgets",
    "blocked_categories",
    "custom_blocked_domains",
    "allowed_domains",
    "blocked_url_paths",
    "safesearch_enforced",
    "lock_manual_dns",
    "eye_break_enabled",
    "offline_grace_days",
    "offline_fallback",
}

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?=[a-z0-9-]*[a-z])[a-z0-9-]{2,63}$"
)
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_GROUP_ID_RE = re.compile(r"^[a-z0-9_-]{1,32}$")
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
    """Ngày của bộ đếm thời lượng trên agent (ScreenTimeTracker reset lúc 0h giờ địa phương).

    Dùng chung ``local_day`` để khớp với ``build_report`` và tránh lệch ngày trong
    khoảng 00:00–06:59 giờ VN (khi ngày UTC vẫn còn là hôm qua).
    """
    return local_day(now_utc)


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
# Audit log & Hash Chain (F4, F5, NT5)
# ---------------------------------------------------------------------------
GENESIS_AUDIT_HASH = "0" * 64
AUDIT_PRUNED_ANCHOR_KEY = "audit_pruned_anchor"
_AUDIT_WRITE_LOCK = threading.Lock()


def _sign_audit_anchor(last_id: int, last_hash: str) -> str:
    key = get_settings().policy_hmac_secret.encode("utf-8")
    msg = f"audit-anchor:{last_id}:{last_hash}".encode("utf-8")
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def _load_audit_pruned_anchor(db: Session) -> dict[str, Any] | None:
    row = db.get(SystemMeta, AUDIT_PRUNED_ANCHOR_KEY)
    if row is None:
        return None
    try:
        data = json.loads(row.value)
        last_id = int(data["last_pruned_id"])
        last_hash = str(data["last_pruned_hash"])
        sig = str(data["hmac"])
    except (ValueError, KeyError, TypeError):
        return {"invalid": True}
    expected = _sign_audit_anchor(last_id, last_hash)
    if not tokens_equal(sig, expected):
        return {"invalid": True}
    return {"last_pruned_id": last_id, "last_pruned_hash": last_hash}


def _save_audit_pruned_anchor(db: Session, last_id: int, last_hash: str) -> None:
    payload = json.dumps(
        {
            "last_pruned_id": last_id,
            "last_pruned_hash": last_hash,
            "hmac": _sign_audit_anchor(last_id, last_hash),
        },
        separators=(",", ":"),
    )
    row = db.get(SystemMeta, AUDIT_PRUNED_ANCHOR_KEY)
    if row is None:
        db.add(SystemMeta(key=AUDIT_PRUNED_ANCHOR_KEY, value=payload, updated_at=utcnow()))
    else:
        row.value = payload
        row.updated_at = utcnow()


def compute_audit_hash(entry: AuditLog, prev_hash: str) -> str:
    """Tính SHA-256 cho 1 dòng AuditLog liên kết với dòng trước (hash chain F5)."""
    payload = {
        "prev_hash": prev_hash,
        "ts": iso(entry.ts),
        "actor_user_id": entry.actor_user_id,
        "actor_label": entry.actor_label,
        "ip": entry.ip,
        "action": entry.action,
        "target_type": entry.target_type,
        "target_id": entry.target_id,
        "child_id": entry.child_id,
        "old_value": entry.old_value,
        "new_value": entry.new_value,
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def verify_audit_chain(db: Session) -> dict[str, Any]:
    """Kiểm tra tính toàn vẹn chuỗi băm SHA-256 của toàn bộ bảng audit_logs."""
    rows = db.scalars(select(AuditLog).order_by(AuditLog.id.asc())).all()
    anchor = _load_audit_pruned_anchor(db)
    if anchor and anchor.get("invalid"):
        return {
            "valid": False,
            "checked": 0,
            "legacy_unhashed": 0,
            "anchor_pruned": False,
            "broken_at_id": None,
            "reason": "Điểm neo kiểm toán sau khi dọn dữ liệu (audit_pruned_anchor) đã bị giả mạo.",
        }

    prev_expected: str | None = None
    checked = 0
    legacy_unhashed = 0
    anchor_pruned = False
    for row in rows:
        if row.entry_hash is None:
            if prev_expected is not None:
                return {
                    "valid": False,
                    "checked": checked,
                    "legacy_unhashed": legacy_unhashed,
                    "anchor_pruned": anchor_pruned,
                    "broken_at_id": row.id,
                    "reason": f"Bản ghi #{row.id} thiếu entry_hash sau khi chuỗi băm đã bắt đầu (nghi xóa mã băm).",
                }
            legacy_unhashed += 1
            continue
        if prev_expected is None:
            if not row.prev_hash or not _SHA256_RE.match(row.prev_hash):
                return {
                    "valid": False,
                    "checked": checked,
                    "legacy_unhashed": legacy_unhashed,
                    "anchor_pruned": anchor_pruned,
                    "broken_at_id": row.id,
                    "reason": f"Bản ghi #{row.id} thiếu hoặc sai định dạng prev_hash.",
                }
            if row.prev_hash != GENESIS_AUDIT_HASH:
                if anchor and tokens_equal(row.prev_hash, str(anchor["last_pruned_hash"])):
                    anchor_pruned = True
                else:
                    return {
                        "valid": False,
                        "checked": checked,
                        "legacy_unhashed": legacy_unhashed,
                        "anchor_pruned": False,
                        "broken_at_id": row.id,
                        "reason": (
                            f"Chuỗi băm tại bản ghi #{row.id} không bắt đầu từ GENESIS "
                            "và không khớp điểm neo dọn dữ liệu hợp lệ."
                        ),
                    }
            link_prev = row.prev_hash
        else:
            if row.prev_hash != prev_expected:
                return {
                    "valid": False,
                    "checked": checked,
                    "legacy_unhashed": legacy_unhashed,
                    "anchor_pruned": anchor_pruned,
                    "broken_at_id": row.id,
                    "reason": f"Chuỗi băm bị đứt tại bản ghi #{row.id} (prev_hash không khớp).",
                }
            link_prev = prev_expected
        recomputed = compute_audit_hash(row, link_prev)
        if not tokens_equal(row.entry_hash, recomputed):
            return {
                "valid": False,
                "checked": checked,
                "legacy_unhashed": legacy_unhashed,
                "anchor_pruned": anchor_pruned,
                "broken_at_id": row.id,
                "reason": f"Nội dung bản ghi #{row.id} đã bị sửa đổi (entry_hash không khớp).",
            }
        prev_expected = row.entry_hash
        checked += 1
    msg = (
        f"Chuỗi băm hợp lệ ({checked} bản ghi được kiểm chứng)."
        if not anchor_pruned
        else f"Chuỗi băm liên kết hợp lệ ({checked} bản ghi; bản ghi cũ hơn đã được dọn theo hạn lưu trữ có neo HMAC)."
    )
    if legacy_unhashed:
        msg += f" Bỏ qua {legacy_unhashed} bản ghi cũ trước khi bật hash chain."
    return {
        "valid": True,
        "checked": checked,
        "legacy_unhashed": legacy_unhashed,
        "anchor_pruned": anchor_pruned,
        "broken_at_id": None,
        "reason": msg,
    }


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
    with _AUDIT_WRITE_LOCK:
        db.flush()
        prev_entry_hash = db.scalar(
            select(AuditLog.entry_hash).where(AuditLog.entry_hash.is_not(None)).order_by(AuditLog.id.desc()).limit(1)
        )
        if not prev_entry_hash:
            anchor = _load_audit_pruned_anchor(db)
            if anchor and not anchor.get("invalid"):
                prev_entry_hash = str(anchor["last_pruned_hash"])
        prev_hash = prev_entry_hash or GENESIS_AUDIT_HASH
        entry = AuditLog(
            ts=utcnow(),
            actor_user_id=actor.id if actor else None,
            actor_label=actor_label or (actor.username if actor else "system"),
            ip=ip or (client_ip(request) if request is not None else None),
            action=action,
            target_type=target_type,
            target_id=target_id,
            child_id=child_id,
            old_value=_to_text(old_value),
            new_value=_to_text(new_value),
            prev_hash=prev_hash,
        )
        entry.entry_hash = compute_audit_hash(entry, prev_hash)
        db.add(entry)
        db.flush()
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
        "prev_hash": entry.prev_hash,
        "entry_hash": entry.entry_hash,
    }


# ---------------------------------------------------------------------------
# Chính sách: mặc định, kiểm tra hợp lệ, ký HMAC & phát hành
# ---------------------------------------------------------------------------
def default_schedule_matrix() -> list[list[int]]:
    """Mặc định 6–11 tuổi: cho phép 07:00–21:00 mọi ngày (ô 14..41)."""
    return [[1 if 14 <= slot <= 41 else 0 for slot in range(48)] for _ in range(7)]


def default_app_group_budgets() -> list[dict[str, Any]]:
    """Ngân sách mặc định theo nhóm ứng dụng (F1 NÊN CÓ: Học tập không giới hạn, Trò chơi 45p)."""
    return [
        {
            "group_id": "study",
            "label": "Học tập",
            "daily_limit_min": None,
            "exempt_from_daily_quota": True,
            "apps": [],
        },
        {
            "group_id": "games",
            "label": "Trò chơi",
            "daily_limit_min": 45,
            "exempt_from_daily_quota": False,
            "apps": [],
        },
    ]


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
        "app_group_budgets": default_app_group_budgets(),
        "blocked_categories": sorted(DEFAULT_BLOCKED_GROUPS_6_11),
        "custom_blocked_domains": [],
        "allowed_domains": [],
        "blocked_url_paths": [],
        "permanent_whitelist_domains": sorted(PERMANENT_WHITELIST),
        "safesearch_enforced": True,
        "lock_manual_dns": True,
        "eye_break_enabled": True,
        "parent_pause_until": None,
        "daily_reward_bonus": None,
        "offline_grace_days": 3,
        "offline_fallback": "fail-open",
    }


_BOOL_STR = {"true": True, "1": True, "on": True, "false": False, "0": False, "off": False}


def domain_overlaps(domain: str, others: set[str]) -> bool:
    """True nếu ``domain`` trùng, là tên miền con, hoặc là tên miền cha của một phần tử ``others`` (dùng bảo vệ NT6)."""
    return any(domain == o or domain.endswith("." + o) or o.endswith("." + domain) for o in others)


def _domain_covered_by(domain: str, allowed: set[str]) -> bool:
    """True chỉ khi ``domain`` trùng hoặc là tên miền con của một mục trong ``allowed`` (KHÔNG xóa domain cha)."""
    return any(domain == a or domain.endswith("." + a) for a in allowed)


def resolve_category_domains(
    db: Session,
    groups: list[str],
    whitelist: set[str],
    allowed: set[str] | None = None,
) -> list[str]:
    """Danh sách tên miền thuộc các nhóm bị chặn (agent nạp vào DNS proxy)."""
    if not groups:
        return []
    rows = db.scalars(
        select(DomainCategory.domain).where(
            (DomainCategory.category.in_(groups)) | (DomainCategory.tag.in_(groups))
        )
    ).all()
    allowed_set = allowed or set()
    return sorted({
        d for d in rows
        if not domain_overlaps(d, whitelist) and not _domain_covered_by(d, allowed_set)
    })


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
    # Chỉ loại bỏ mục trùng hoặc subdomain của allowed_domains; giữ nguyên domain cha để Agent ưu tiên allowed_domains trước
    allowed = set(doc.get("allowed_domains", []))
    doc["category_blocked_domains"] = resolve_category_domains(
        db, list(doc.get("blocked_categories", [])), whitelist, allowed=allowed
    )
    doc["issued_at"] = iso(utcnow())
    doc["signature_hmac"] = sign_policy(doc)
    return doc


def _bad(msg: str) -> HTTPException:
    return HTTPException(422, msg)


def _parse_strict_int(val: Any, field_name: str) -> int:
    if isinstance(val, bool) or isinstance(val, float):
        raise _bad(f"{field_name} phải là số nguyên")
    if isinstance(val, str):
        s = val.strip()
        if not s or (s.startswith(("+", "-")) and not s[1:].isdigit()) or (not s.startswith(("+", "-")) and not s.isdigit()):
            raise _bad(f"{field_name} phải là số nguyên")
        return int(s)
    if isinstance(val, int):
        return val
    raise _bad(f"{field_name} phải là số nguyên")


def canonicalize_url_path(raw_path: str) -> str:
    """Chuẩn hóa đường dẫn URL (giải mã %xx, gộp //, xử lý . và ..) chống vượt rào."""
    clean = unquote(str(raw_path or "/")).split("?", 1)[0].split("#", 1)[0].strip()
    if not clean.startswith("/"):
        clean = "/" + clean
    norm = posixpath.normpath(clean)
    if not norm.startswith("/"):
        norm = "/" + norm
    return (norm.rstrip("/") or "/").lower()


def _clean_app_entries(apps: Any, field_name: str, *, require_sha256: bool) -> list[dict[str, str]]:
    if not isinstance(apps, list):
        raise _bad(f"{field_name} phải là danh sách")
    cleaned_apps: list[dict[str, str]] = []
    for app in apps:
        if not isinstance(app, dict):
            raise _bad(f"Mỗi phần tử {field_name} phải là object {{name, sha256}}")
        name = normalize_app_name(app.get("name", ""))
        digest = str(app.get("sha256", "")).strip().lower()
        if not name:
            raise _bad("Thiếu tên tiến trình")
        if digest and not _SHA256_RE.match(digest):
            raise _bad(f"SHA-256 không hợp lệ cho {name}")
        if require_sha256 and not digest:
            raise _bad(f"Ứng dụng chặn {name} phải kèm SHA-256 (F2)")
        cleaned_apps.append({"name": name, "sha256": digest})
    return cleaned_apps


def _parse_bool(val: Any, field_name: str) -> bool:
    if isinstance(val, str) and val.strip().lower() in _BOOL_STR:
        val = _BOOL_STR[val.strip().lower()]
    if not isinstance(val, bool):
        raise _bad(f"{field_name} phải là true/false")
    return val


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
            val = _parse_strict_int(changes[key], key)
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
            out[key] = _clean_app_entries(changes[key], key, require_sha256=(key == "blocked_apps"))

    if "app_group_budgets" in changes:
        raw_groups = changes["app_group_budgets"]
        if not isinstance(raw_groups, list) or len(raw_groups) > 10:
            raise _bad("app_group_budgets phải là danh sách tối đa 10 nhóm")
        cleaned_groups: list[dict[str, Any]] = []
        seen_ids: set[str] = set()
        for grp in raw_groups:
            if not isinstance(grp, dict):
                raise _bad("Mỗi nhóm trong app_group_budgets phải là object")
            gid = str(grp.get("group_id", "")).strip().lower()
            if not _GROUP_ID_RE.match(gid) or gid in seen_ids:
                raise _bad(f"group_id không hợp lệ hoặc bị trùng: {gid!r}")
            seen_ids.add(gid)
            label = str(grp.get("label", gid)).strip()[:40] or gid
            raw_limit = grp.get("daily_limit_min")
            limit_min: int | None
            if raw_limit is None or raw_limit == "":
                limit_min = None
            else:
                limit_min = _parse_strict_int(raw_limit, f"daily_limit_min của nhóm {gid}")
                if not 1 <= limit_min <= 24 * 60:
                    raise _bad(f"daily_limit_min của nhóm {gid} phải trong khoảng 1–1440 phút")
            exempt = _parse_bool(
                grp.get("exempt_from_daily_quota", limit_min is None),
                "exempt_from_daily_quota",
            )
            apps = _clean_app_entries(grp.get("apps", []), f"app_group_budgets[{gid}].apps", require_sha256=False)
            cleaned_groups.append(
                {
                    "group_id": gid,
                    "label": label,
                    "daily_limit_min": limit_min,
                    "exempt_from_daily_quota": exempt,
                    "apps": apps,
                }
            )
        out["app_group_budgets"] = cleaned_groups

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
        # Chỉ gỡ mục chặn trùng khớp hoặc là subdomain của allowed_domains (không bao giờ gỡ domain cha
        # như roblox.com khi phụ huynh chỉ duyệt một subdomain ok.roblox.com — Agent kiểm tra allowed_domains trước).
        out["custom_blocked_domains"] = [
            d for d in out.get("custom_blocked_domains", []) if not _domain_covered_by(d, allowed_clean)
        ]

    if "custom_blocked_domains" in changes and "allowed_domains" not in changes:
        # Phụ huynh chủ động chặn lại một tên miền từng được phép → bỏ khỏi allowed_domains
        newly = set(out["custom_blocked_domains"]) - set(current.get("custom_blocked_domains", []))
        out["allowed_domains"] = [a for a in out.get("allowed_domains", []) if not _domain_covered_by(a, newly)]

    if "safesearch_enforced" in changes:
        out["safesearch_enforced"] = _parse_bool(changes["safesearch_enforced"], "safesearch_enforced")

    if "lock_manual_dns" in changes:
        out["lock_manual_dns"] = _parse_bool(changes["lock_manual_dns"], "lock_manual_dns")

    if "eye_break_enabled" in changes:
        out["eye_break_enabled"] = _parse_bool(changes["eye_break_enabled"], "eye_break_enabled")

    if "blocked_url_paths" in changes:
        raw_paths = changes["blocked_url_paths"]
        if not isinstance(raw_paths, list):
            raise _bad("blocked_url_paths phải là danh sách")
        nt6 = _nt6_set(db) | set(current.get("permanent_whitelist_domains", []))
        cleaned_paths: set[str] = set()
        for raw in raw_paths:
            text = str(raw).strip()
            if not text:
                continue
            if "://" in text:
                parts = urlsplit(text)
                host = (parts.hostname or "").strip().lower().rstrip(".")
                path = parts.path or ""
            else:
                if "/" not in text:
                    raise _bad(f"Quy tắc đường dẫn phải có dạng tenmien.com/duong-dan: {raw}")
                host_part, path_part = text.split("/", 1)
                host = normalize_domain(host_part)
                path = "/" + path_part.split("?", 1)[0].split("#", 1)[0]
            path = canonicalize_url_path(path)
            if not is_valid_domain(host):
                raise _bad(f"Tên miền không hợp lệ trong blocked_url_paths: {raw}")
            if path == "/" or any(ch.isspace() for ch in path) or len(path) > 200:
                raise _bad(f"Đường dẫn không hợp lệ trong blocked_url_paths: {raw}")
            if any(host == w or host.endswith("." + w) or w.endswith("." + host) for w in nt6):
                raise _bad(f"{host} thuộc danh sách miễn chặn vĩnh viễn (NT6), không thể chặn đường dẫn.")
            cleaned_paths.add(f"{host}{path}")
        out["blocked_url_paths"] = sorted(cleaned_paths)

    if "offline_grace_days" in changes:
        days = _parse_strict_int(changes["offline_grace_days"], "offline_grace_days")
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
    data = json.loads(pol.body_json)
    data.setdefault("app_group_budgets", default_app_group_budgets())
    data.setdefault("lock_manual_dns", True)
    data.setdefault("blocked_url_paths", [])
    data.setdefault("eye_break_enabled", True)
    data.setdefault("parent_pause_until", None)
    data.setdefault("daily_reward_bonus", None)
    return data


def active_parent_pause_until(body: dict[str, Any], now_utc: datetime | None = None) -> str | None:
    """Trả về mốc UTC ISO nếu chế độ 'tạm nghỉ của phụ huynh' (F4) đang còn hiệu lực."""
    raw = body.get("parent_pause_until")
    if not raw:
        return None
    try:
        until_dt = parse_ts(raw)
    except ValueError:
        return None
    if (now_utc or utcnow()) < until_dt:
        return iso(until_dt)
    return None


def active_reward_bonus_minutes(body: dict[str, Any], day_str: str | None = None) -> int:
    """Trả về tổng phút thưởng nhiệm vụ đã duyệt trong ngày địa phương hiện tại (F1)."""
    bonus = body.get("daily_reward_bonus")
    if not isinstance(bonus, dict):
        return 0
    target_day = day_str or local_day()
    if bonus.get("day") != target_day:
        return 0
    try:
        return max(0, int(bonus.get("minutes", 0)))
    except (TypeError, ValueError):
        return 0


async def notify_policy_sync(child: Child) -> int:
    """Đẩy tín hiệu SYNC_POLICY qua WebSocket để Agent kéo chính sách mới trong < 5s."""
    notified = 0
    msg = {"command_id": new_id("sync"), "action": "SYNC_POLICY", "issued_at": iso(utcnow())}
    for dev in child.devices:
        if dev.revoked_at is None and command_hub.is_online(dev.id):
            if await command_hub.send(dev.id, msg):
                notified += 1
    return notified


def _bump_and_sign_policy(db: Session, child: Child, pol: Policy, updated: dict[str, Any], actor: User | None) -> dict[str, Any]:
    pol.version = int(policy_body(pol).get("policy_version", pol.version)) + 1
    updated["policy_version"] = pol.version
    updated["policy_id"] = pol.id
    updated["child_id"] = child.id
    pol.body_json = json.dumps(updated, ensure_ascii=False)
    doc = build_signed_document(db, updated)
    pol.signature_hmac = doc["signature_hmac"]
    pol.updated_at = utcnow()
    if actor is not None:
        pol.updated_by = actor.id
    return doc


def set_parent_pause(
    db: Session,
    *,
    child: Child,
    minutes: int | None,
    actor: User,
    request: Request | None,
) -> dict[str, Any]:
    """Bật chế độ tạm nghỉ 2 giờ (minutes > 0) hoặc tiếp tục kiểm soát (minutes is None/0)."""
    pol = get_or_create_policy(db, child)
    current = policy_body(pol)
    old_until = active_parent_pause_until(current)
    updated = dict(current)
    if minutes and minutes > 0:
        dur = max(1, min(120, int(minutes)))
        new_until = iso(utcnow() + timedelta(minutes=dur))
        updated["parent_pause_until"] = new_until
        action = "parent_pause_started"
    else:
        new_until = None
        updated["parent_pause_until"] = None
        action = "parent_pause_ended"
    doc = _bump_and_sign_policy(db, child, pol, updated, actor)
    audit(
        db,
        request=request,
        actor=actor,
        action=action,
        target_type="policy",
        target_id=pol.id,
        child_id=child.id,
        old_value={"parent_pause_until": old_until},
        new_value={"parent_pause_until": new_until},
    )
    db.commit()
    return doc


def grant_reward_bonus(
    db: Session,
    *,
    child: Child,
    minutes: int,
    actor: User,
) -> dict[str, Any]:
    """Cộng phút thưởng nhiệm vụ đã duyệt vào daily_reward_bonus (không làm tròn 15p)."""
    pol = get_or_create_policy(db, child)
    current = policy_body(pol)
    today = local_day()
    prev = active_reward_bonus_minutes(current, today)
    updated = dict(current)
    updated["daily_reward_bonus"] = {"day": today, "minutes": prev + max(0, int(minutes))}
    return _bump_and_sign_policy(db, child, pol, updated, actor)


def serialize_reward_task(task: RewardTask) -> dict[str, Any]:
    return {
        "id": task.id,
        "child_id": task.child_id,
        "title": safe_decrypt(task.title_enc, "reward.title") or task.id,
        "reward_minutes": task.reward_minutes,
        "status": task.status,
        "child_note": safe_decrypt(task.child_note_enc, "reward.child_note") if task.child_note_enc else "",
        "parent_note": safe_decrypt(task.parent_note_enc, "reward.parent_note") if task.parent_note_enc else "",
        "created_at": iso(task.created_at),
        "submitted_at": iso(task.submitted_at),
        "decided_at": iso(task.decided_at),
    }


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
        if key in ("blocked_categories", "custom_blocked_domains", "allowed_domains", "blocked_url_paths") and isinstance(value, list):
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
    cleared_pause_child: Child | None = None
    if action == "LOCK_NOW":
        child = db.get(Child, device.child_id)
        if child is not None:
            pol = get_or_create_policy(db, child)
            body = policy_body(pol)
            if active_parent_pause_until(body):
                updated = dict(body)
                updated["parent_pause_until"] = None
                _bump_and_sign_policy(db, child, pol, updated, actor)
                cleared_pause_child = child
    cmd = PendingCommand(device_id=device.id, action=action, created_by=actor.id if actor else None)
    db.add(cmd)
    db.commit()
    if command_hub.is_online(device.id) and claim_command(db, cmd.id):
        # Đã "giành" lệnh (delivered_at) TRƯỚC khi gửi → heartbeat chạy song song không giao trùng
        if not await command_hub.send(device.id, command_message(cmd)):
            release_command(db, cmd.id)  # gửi thất bại → trả lại hàng đợi cho heartbeat
    if cleared_pause_child is not None:
        await notify_policy_sync(cleared_pause_child)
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

    end_utc = utcnow() + timedelta(minutes=5)
    events = db.execute(
        select(Event.type, Event.subject, Event.duration_sec).where(
            Event.child_id == child_id, Event.ts >= start_utc, Event.ts <= end_utc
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

    today_group_rows = db.execute(
        select(DailyAppGroupUsage.group_id, func.sum(DailyAppGroupUsage.used_seconds))
        .where(DailyAppGroupUsage.child_id == child_id, DailyAppGroupUsage.day == today_local.isoformat())
        .group_by(DailyAppGroupUsage.group_id)
    ).all()
    group_sec_map = {gid: int(sec or 0) for gid, sec in today_group_rows}
    pol_row = db.scalar(select(Policy).where(Policy.child_id == child_id))
    pol_groups = policy_body(pol_row).get("app_group_budgets", []) if pol_row is not None else []
    app_group_usage = []
    seen_gids: set[str] = set()
    for grp in pol_groups:
        gid = str(grp.get("group_id", ""))
        if not gid:
            continue
        seen_gids.add(gid)
        limit_min = grp.get("daily_limit_min")
        used_min = round(group_sec_map.get(gid, 0) / 60)
        app_group_usage.append(
            {
                "group_id": gid,
                "label": str(grp.get("label", gid)),
                "used_minutes": used_min,
                "limit_minutes": limit_min,
                "remaining_minutes": None if limit_min is None else max(0, int(limit_min) - used_min),
                "exempt_from_daily_quota": bool(grp.get("exempt_from_daily_quota", False)),
            }
        )
    for gid, sec in sorted(group_sec_map.items()):
        if gid not in seen_gids:
            app_group_usage.append(
                {
                    "group_id": gid,
                    "label": gid,
                    "used_minutes": round(sec / 60),
                    "limit_minutes": None,
                    "remaining_minutes": None,
                    "exempt_from_daily_quota": False,
                }
            )

    max_daily = max([d["minutes"] for d in daily_usage] + [1])
    return {
        "child_id": child_id,
        "range_days": days,
        "from": start_local.isoformat(),
        "to": today_local.isoformat(),
        "daily_usage": daily_usage,
        "max_daily_minutes": max_daily,
        "weekly_total_minutes": sum(d["minutes"] for d in daily_usage),
        "app_group_usage": app_group_usage,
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
            DailyUsage.child_id == child_id, DailyUsage.day == local_day()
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
        "app_group_usage": db.execute(
            delete(DailyAppGroupUsage).where(DailyAppGroupUsage.child_id == child_id)
        ).rowcount
        or 0,
        "requests": db.execute(delete(ChildRequest).where(ChildRequest.child_id == child_id)).rowcount
        or 0,
        "reward_tasks": db.execute(delete(RewardTask).where(RewardTask.child_id == child_id)).rowcount
        or 0,
    }
    pol = db.scalar(select(Policy).where(Policy.child_id == child_id))
    if pol is not None:
        body = policy_body(pol)
        if body.get("daily_reward_bonus") is not None:
            updated = dict(body)
            updated["daily_reward_bonus"] = None
            child = db.get(Child, child_id)
            if child is not None:
                _bump_and_sign_policy(db, child, pol, updated, None)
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
    # Trước khi dọn audit_logs quá hạn, ghi lại điểm neo HMAC của bản ghi có hash cuối cùng bị xóa
    with _AUDIT_WRITE_LOCK:
        pruned_tail = db.scalar(
            select(AuditLog)
            .where(AuditLog.ts < audit_cutoff, AuditLog.entry_hash.is_not(None))
            .order_by(AuditLog.id.desc())
            .limit(1)
        )
        if pruned_tail is not None and pruned_tail.entry_hash:
            _save_audit_pruned_anchor(db, pruned_tail.id, pruned_tail.entry_hash)
        audit_deleted = db.execute(delete(AuditLog).where(AuditLog.ts < audit_cutoff)).rowcount or 0

    counts = {
        "events": db.execute(delete(Event).where(Event.ts < cutoff)).rowcount or 0,
        "daily_usage": db.execute(delete(DailyUsage).where(DailyUsage.day < cutoff_day)).rowcount or 0,
        "app_group_usage": db.execute(
            delete(DailyAppGroupUsage).where(DailyAppGroupUsage.day < cutoff_day)
        ).rowcount
        or 0,
        "requests": db.execute(delete(ChildRequest).where(ChildRequest.created_at < cutoff)).rowcount
        or 0,
        "reward_tasks": db.execute(delete(RewardTask).where(RewardTask.created_at < cutoff)).rowcount
        or 0,
        "audit_logs": audit_deleted,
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
