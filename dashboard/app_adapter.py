"""Adapter tích hợp Dashboard Phụ huynh & Màn hình Trẻ (Jinja2 + Vanilla JS).

Thành viên 3 phụ trách:
- Render toàn bộ template responsive tại dashboard/templates/.
- Hỗ trợ bảo vệ CSRF cho mọi thao tác ghi, kiểm tra RBAC (parent/child-view/admin) & chống IDOR.
- Parse & validate form chính sách (lịch 7x48, ứng dụng SHA-256, bảo toàn whitelist NT6).
- Xuất báo cáo tuần ra CSV.
- Cung cấp hàm mount_dashboard(app) cho OGK-Server (FastAPI) của Thành viên 2.
"""

from __future__ import annotations

import csv
import hmac
import io
import json
import posixpath
import secrets
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import unquote, urlsplit

from jinja2 import Environment, FileSystemLoader, select_autoescape

DASHBOARD_DIR = Path(__file__).resolve().parent
TEMPLATES_DIR = DASHBOARD_DIR / "templates"
STATIC_DIR = DASHBOARD_DIR / "static"

PERMANENT_NT6_WHITELIST: Tuple[str, ...] = (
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


def _normalize_domain(raw: str) -> str:
    """Rút gọn hostname từ chuỗi bất kỳ (kể cả URL đầy đủ), đồng bộ với server/app/services.py."""
    text = str(raw or "").strip().lower()
    if "://" in text:
        text = urlsplit(text).hostname or ""
    text = text.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    text = text.split("@")[-1].split(":", 1)[0]
    return text.strip(".")


def _domain_overlaps(a: str, b: str) -> bool:
    a = _normalize_domain(a)
    b = _normalize_domain(b)
    if not a or not b:
        return False
    return a == b or a.endswith("." + b) or b.endswith("." + a)


def _domain_covered_by(domain: str, allow_set: Iterable[str]) -> bool:
    d = _normalize_domain(domain)
    if not d:
        return False
    for allowed in allow_set:
        a = _normalize_domain(allowed)
        if a and (d == a or d.endswith("." + a)):
            return True
    return False


def _canonicalize_url_path(raw_path: str) -> str:
    decoded = unquote((raw_path or "").strip())
    if not decoded.startswith("/"):
        decoded = "/" + decoded
    norm = posixpath.normpath(decoded)
    if not norm.startswith("/"):
        norm = "/" + norm
    return norm.rstrip("/").lower() if norm != "/" else "/"


def default_schedule_matrix_7x48() -> List[List[int]]:
    """Lịch tuần 7x48 mặc định cho trẻ 6-11 tuổi: cho phép 07:00-21:00 (ô 14..41)."""
    return [[1 if 14 <= slot <= 41 else 0 for slot in range(48)] for _ in range(7)]


class CSRFManager:
    """Sinh và xác minh CSRF token theo phiên (constant-time compare)."""

    def generate_token(self) -> str:
        return secrets.token_urlsafe(32)

    def verify_token(self, session_token: Optional[str], submitted_token: Optional[str]) -> bool:
        if not session_token or not submitted_token:
            return False
        return hmac.compare_digest(session_token, submitted_token)


def check_role_allowed(user_role: str, allowed_roles: Iterable[str]) -> bool:
    """Kiểm tra phân quyền RBAC (parent, child-view, admin)."""
    return user_role in set(allowed_roles)


def check_child_ownership(
    actor_user_id: str,
    actor_role: str,
    target_child_owner_id: str,
    actor_child_id: Optional[str] = None,
    target_child_id: Optional[str] = None,
) -> bool:
    """Kiểm tra quyền sở hữu chống IDOR ở tầng truy vấn/hiển thị."""
    if actor_role == "admin":
        return True
    if actor_role == "parent":
        return actor_user_id == target_child_owner_id
    if actor_role == "child-view":
        return bool(actor_child_id and target_child_id and actor_child_id == target_child_id)
    return False


def validate_schedule_matrix_7x48(matrix: Any) -> List[List[int]]:
    """Xác thực ma trận lịch tuần đúng kích thước 7 ngày x 48 khung 30 phút (giá trị 0 hoặc 1)."""
    if not isinstance(matrix, list) or len(matrix) != 7:
        raise ValueError("schedule_matrix_7x48 phải có đúng 7 hàng (T2-CN).")
    cleaned: List[List[int]] = []
    for row in matrix:
        if not isinstance(row, list) or len(row) != 48:
            raise ValueError("Mỗi ngày trong schedule_matrix_7x48 phải có đúng 48 ô (30 phút/ô).")
        cleaned.append([1 if int(cell) else 0 for cell in row])
    return cleaned


def _parse_app_lines(raw_text: str, *, require_sha256: bool) -> List[Dict[str, str]]:
    """Parse danh sách ứng dụng dạng `ten_file.exe|sha256_hex` (SHA-256 tùy chọn nếu không bắt buộc)."""
    apps: List[Dict[str, str]] = []
    for line in raw_text.splitlines():
        line = line.strip()
        if not line:
            continue
        if "|" in line:
            name, digest = [part.strip() for part in line.split("|", 1)]
            digest = digest.lower()
            if not name or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
                raise ValueError(f"SHA-256 không hợp lệ cho {name}")
        else:
            if require_sha256:
                raise ValueError(f"Thiếu mã SHA-256 cho ứng dụng: {line}")
            name, digest = line, ""
        apps.append({"name": name, "sha256": digest})
    return apps


def parse_blocked_apps_text(raw_text: str) -> List[Dict[str, str]]:
    """Parse danh sách ứng dụng chặn dạng `ten_file.exe|sha256_hex`."""
    return _parse_app_lines(raw_text, require_sha256=True)


def parse_app_group_apps_text(raw_text: str) -> List[Dict[str, str]]:
    """Parse danh sách ứng dụng theo nhóm dạng `ten_file.exe` hoặc `ten_file.exe|sha256_hex`."""
    return _parse_app_lines(raw_text, require_sha256=False)


def parse_allowed_apps_text(raw_text: str) -> List[Dict[str, str]]:
    """Parse danh sách ứng dụng cho phép dạng `ten_file.exe` hoặc `ten_file.exe|sha256_hex`."""
    return _parse_app_lines(raw_text, require_sha256=False)


def _parse_group_limit(raw_val: Any) -> Optional[int]:
    text = str(raw_val if raw_val is not None else "").strip()
    if not text:
        return None
    val = int(text)
    if val < 1 or val > 1440:
        raise ValueError("Hạn mức nhóm ứng dụng phải từ 1 đến 1440 phút (hoặc để trống = không giới hạn).")
    return val


def parse_policy_form(form_data: Dict[str, Any], current_policy: Dict[str, Any]) -> Dict[str, Any]:
    """Chuyển dữ liệu form HTML thành Policy JSON chuẩn TECH_CONTRACT §2 và bảo toàn NT6."""
    raw_matrix = form_data.get("schedule_matrix_7x48", "[]")
    matrix = json.loads(raw_matrix) if isinstance(raw_matrix, str) else raw_matrix
    validated_matrix = validate_schedule_matrix_7x48(matrix)

    age_group = str(form_data.get("age_group", current_policy.get("age_group", "6-11"))).strip()
    if age_group not in ("6-11", "12-15"):
        raise ValueError("Nhóm tuổi phải là '6-11' hoặc '12-15'.")

    weekday_min = int(form_data.get("daily_quota_weekday_min", 90))
    weekend_min = int(form_data.get("daily_quota_weekend_min", 120))
    if not (0 <= weekday_min <= 1440) or not (0 <= weekend_min <= 1440):
        raise ValueError("Hạn mức ngày phải trong khoảng 0–1440 phút.")

    offline_days = int(form_data.get("offline_grace_days", 3))
    if not (1 <= offline_days <= 30):
        raise ValueError("Số ngày áp cache ngoại tuyến phải trong khoảng 1–30 ngày.")

    offline_fallback = str(form_data.get("offline_fallback", "fail-open")).strip()
    if offline_fallback not in ("fail-open", "fail-closed"):
        raise ValueError("Hành vi ngoại tuyến phải là 'fail-open' hoặc 'fail-closed'.")

    if "allowed_domains" in form_data:
        raw_allowed = str(form_data.get("allowed_domains", ""))
        allowed_domains = sorted({_normalize_domain(d) for d in raw_allowed.splitlines() if _normalize_domain(d)})
    else:
        allowed_domains = list(current_policy.get("allowed_domains", []))

    raw_custom = str(form_data.get("custom_blocked_domains", ""))
    # Bảo vệ NT6: tuyệt đối không cho phép đưa domain miễn chặn vĩnh viễn (hoặc subdomain/superdomain) vào danh sách chặn
    nt6_set = {_normalize_domain(d) for d in PERMANENT_NT6_WHITELIST} | {
        _normalize_domain(str(d)) for d in current_policy.get("permanent_whitelist_domains", []) if _normalize_domain(str(d))
    }
    seen_custom: set[str] = set()
    custom_domains: List[str] = []
    for raw_line in raw_custom.splitlines():
        d = _normalize_domain(raw_line)
        if not d or d in seen_custom:
            continue
        if any(_domain_overlaps(d, protected) for protected in nt6_set):
            continue
        if _domain_covered_by(d, allowed_domains):
            continue
        seen_custom.add(d)
        custom_domains.append(d)

    if "blocked_url_paths" in form_data:
        raw_paths = str(form_data.get("blocked_url_paths", ""))
        cleaned_paths: List[str] = []
        for line in raw_paths.splitlines():
            text = line.strip()
            if not text:
                continue
            if "://" in text:
                sp = urlsplit(text)
                host = (sp.hostname or "").strip().lower().rstrip(".")
                path = _canonicalize_url_path(sp.path or "")
            else:
                if "/" not in text:
                    raise ValueError(f"Quy tắc đường dẫn phải có dạng tenmien.com/duong-dan: {text}")
                h_part, p_part = text.split("/", 1)
                host = h_part.strip().lower().rstrip(".")
                path = _canonicalize_url_path("/" + p_part.split("?", 1)[0].split("#", 1)[0])
            if not host or path == "/":
                raise ValueError(f"Quy tắc đường dẫn không hợp lệ: {text}")
            if not any(_domain_overlaps(host, protected) for protected in nt6_set):
                cleaned_paths.append(f"{host}{path}")
        blocked_url_paths = sorted(set(cleaned_paths))
    else:
        blocked_url_paths = list(current_policy.get("blocked_url_paths", []))

    eye_break_enabled = (
        bool(form_data.get("eye_break_enabled"))
        if "app_group_budgets_submitted" in form_data or "eye_break_enabled" in form_data
        else bool(current_policy.get("eye_break_enabled", True))
    )

    blocked_apps = parse_blocked_apps_text(str(form_data.get("blocked_apps_text", "")))
    if "allowed_apps_text" in form_data:
        allowed_apps = parse_allowed_apps_text(str(form_data.get("allowed_apps_text", "")))
    else:
        allowed_apps = list(current_policy.get("allowed_apps", []))
    categories = form_data.get("blocked_categories", [])
    if isinstance(categories, str):
        categories = [categories]

    if "app_group_budgets_submitted" in form_data:
        study_limit = _parse_group_limit(form_data.get("study_limit_min", ""))
        games_limit = _parse_group_limit(form_data.get("games_limit_min", "45"))
        extra_groups = [
            dict(g)
            for g in current_policy.get("app_group_budgets", [])
            if isinstance(g, dict) and g.get("group_id") not in ("study", "games")
        ]
        app_group_budgets = [
            {
                "group_id": "study",
                "label": "Học tập",
                "daily_limit_min": study_limit,
                "exempt_from_daily_quota": bool(form_data.get("study_exempt")),
                "apps": parse_app_group_apps_text(str(form_data.get("study_apps_text", ""))),
            },
            {
                "group_id": "games",
                "label": "Trò chơi",
                "daily_limit_min": games_limit,
                "exempt_from_daily_quota": bool(form_data.get("games_exempt")),
                "apps": parse_app_group_apps_text(str(form_data.get("games_apps_text", ""))),
            },
            *extra_groups,
        ]
        lock_manual_dns = bool(form_data.get("lock_manual_dns"))
    else:
        app_group_budgets = list(current_policy.get("app_group_budgets", []))
        lock_manual_dns = (
            bool(form_data.get("lock_manual_dns"))
            if "lock_manual_dns" in form_data
            else bool(current_policy.get("lock_manual_dns", True))
        )

    updated = dict(current_policy)
    updated.update(
        {
            "policy_version": int(current_policy.get("policy_version", 1)) + 1,
            "age_group": age_group,
            "daily_quota_weekday_min": weekday_min,
            "daily_quota_weekend_min": weekend_min,
            "schedule_matrix_7x48": validated_matrix,
            "blocked_apps": blocked_apps,
            "allowed_apps": allowed_apps,
            "app_group_budgets": app_group_budgets,
            "blocked_categories": list(categories),
            "custom_blocked_domains": custom_domains,
            "allowed_domains": allowed_domains,
            "blocked_url_paths": blocked_url_paths,
            "permanent_whitelist_domains": sorted(nt6_set),
            "safesearch_enforced": bool(form_data.get("safesearch_enforced")),
            "lock_manual_dns": lock_manual_dns,
            "eye_break_enabled": eye_break_enabled,
            "offline_grace_days": offline_days,
            "offline_fallback": offline_fallback,
        }
    )
    return updated


def _csv_safe(value: Any) -> Any:
    """Chống CSV/Formula Injection (CWE-1236) khi mở bằng Excel/LibreOffice."""
    if not isinstance(value, str):
        return value
    stripped = value.lstrip(" \t\r\n")
    if value and (
        value[0] in ("=", "+", "-", "@", "\t", "\r", "\n")
        or (stripped and stripped[0] in ("=", "+", "-", "@"))
    ):
        return "'" + value
    return value


def export_weekly_report_csv(child_name: str, report: Dict[str, Any]) -> str:
    """Xuất báo cáo sử dụng tuần ra chuỗi CSV (NÊN CÓ trong TODO.md)."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["OGK Weekly Report", _csv_safe(child_name)])
    writer.writerow([])
    writer.writerow(["Section", "Item", "Value", "Unit"])
    for day in report.get("daily_usage", []):
        writer.writerow(["DailyUsage", _csv_safe(day["label"]), day["minutes"], "minutes"])
    for app in report.get("top_apps", []):
        writer.writerow(["TopApp", _csv_safe(app["subject"]), app["minutes"], "minutes"])
    for dom in report.get("top_domains", []):
        writer.writerow(["TopDomain", _csv_safe(dom["subject"]), dom["count"], "queries"])
    writer.writerow(["Summary", "BlockedCount", report.get("blocked_count", 0), "events"])
    return buf.getvalue()


class DashboardRenderer:
    """Render Jinja2 templates của Dashboard Phụ huynh & Màn hình Trẻ."""

    def __init__(self, templates_dir: Path = TEMPLATES_DIR) -> None:
        self.env = Environment(
            loader=FileSystemLoader(str(templates_dir)),
            autoescape=select_autoescape(["html", "xml"]),
        )

    def render(self, template_name: str, context: Dict[str, Any]) -> str:
        template = self.env.get_template(template_name)
        return template.render(**context)


def build_demo_context() -> Dict[str, Any]:
    """Dữ liệu mẫu chuẩn TECH_CONTRACT để kiểm thử và xem trước giao diện."""
    child_1 = {
        "child_id": "child_01",
        "owner_id": "parent_01",
        "name": "Bé Minh",
        "age_group": "6-11",
        "used_minutes": 55,
        "quota_minutes": 90,
        "remaining_minutes": 35,
    }
    child_2 = {
        "child_id": "child_02",
        "owner_id": "parent_01",
        "name": "Bé An",
        "age_group": "12-15",
        "used_minutes": 40,
        "quota_minutes": 120,
        "remaining_minutes": 80,
    }
    policy = {
        "policy_id": "pol_01",
        "policy_version": 3,
        "child_id": "child_01",
        "age_group": "6-11",
        "daily_quota_weekday_min": 90,
        "daily_quota_weekend_min": 120,
        "schedule_matrix_7x48": default_schedule_matrix_7x48(),
        "blocked_apps": [
            {"name": "game_demo.exe", "sha256": "a" * 64},
        ],
        "allowed_apps": [],
        "app_group_budgets": [
            {
                "group_id": "study",
                "label": "Học tập",
                "daily_limit_min": None,
                "exempt_from_daily_quota": True,
                "apps": [{"name": "scratch.exe", "sha256": ""}, {"name": "winword.exe", "sha256": ""}],
            },
            {
                "group_id": "games",
                "label": "Trò chơi",
                "daily_limit_min": 45,
                "exempt_from_daily_quota": False,
                "apps": [{"name": "roblox.exe", "sha256": ""}],
            },
        ],
        "blocked_categories": ["adult_sim", "social", "games", "gambling_sim", "doh_bypass"],
        "custom_blocked_domains": ["example-game.test"],
        "allowed_domains": [],
        "blocked_url_paths": [],
        "permanent_whitelist_domains": list(PERMANENT_NT6_WHITELIST),
        "safesearch_enforced": True,
        "lock_manual_dns": True,
        "eye_break_enabled": True,
        "offline_grace_days": 3,
        "offline_fallback": "fail-open",
    }
    devices = [
        {
            "device_id": "dev_01",
            "child_id": "child_01",
            "name": "PC Học Tập Phòng Khách",
            "online": True,
            "policy_version": 3,
            "last_heartbeat": "2026-12-05T12:25:00Z",
        }
    ]
    requests_list = [
        {
            "id": "req_01",
            "child_id": "child_01",
            "kind": "extra_time",
            "requested_minutes": 15,
            "reason": "Con đang làm nốt bài tập Toán trên OLM",
            "status": "pending",
            "ts": "2026-12-05T12:20:00Z",
        },
        {
            "id": "req_02",
            "child_id": "child_01",
            "kind": "false_positive",
            "subject": "scratch.mit.edu",
            "reason": "Trang lập trình thầy cô giao",
            "status": "approved",
            "parent_note": "Ba đã mở lại cho con học nhé!",
            "ts": "2026-12-04T14:10:00Z",
        },
    ]
    report = {
        "daily_usage": [
            {"label": "T2", "minutes": 65},
            {"label": "T3", "minutes": 80},
            {"label": "T4", "minutes": 50},
            {"label": "T5", "minutes": 90},
            {"label": "T6", "minutes": 75},
            {"label": "T7", "minutes": 110},
            {"label": "CN", "minutes": 55},
        ],
        "max_daily_minutes": 110,
        "blocked_count": 4,
        "app_group_usage": [
            {
                "group_id": "study",
                "label": "Học tập",
                "used_minutes": 25,
                "limit_minutes": None,
                "remaining_minutes": None,
                "exempt_from_daily_quota": True,
            },
            {
                "group_id": "games",
                "label": "Trò chơi",
                "used_minutes": 15,
                "limit_minutes": 45,
                "remaining_minutes": 30,
                "exempt_from_daily_quota": False,
            },
        ],
        "top_apps": [
            {"subject": "msedge.exe", "minutes": 30},
            {"subject": "scratch.exe", "minutes": 15},
            {"subject": "winword.exe", "minutes": 10},
        ],
        "top_domains": [
            {"subject": "olm.vn", "count": 14},
            {"subject": "khanacademy.org", "count": 9},
            {"subject": "wikipedia.org", "count": 6},
        ],
    }
    audit_logs = [
        {
            "ts": "2026-12-05T08:00:00Z",
            "actor": "parent_demo",
            "ip": "192.168.1.10",
            "action": "daily_quota_weekday_min: 60 -> 90 (policy v2 -> v3)",
        },
        {
            "ts": "2026-12-04T19:15:00Z",
            "actor": "parent_demo",
            "ip": "192.168.1.10",
            "action": "safesearch_enforced: false -> true",
        },
    ]
    return {
        "children": [child_1, child_2],
        "selected_child": child_1,
        "selected_child_id": child_1["child_id"],
        "policy": policy,
        "devices": devices,
        "requests_list": requests_list,
        "pending_requests_count": sum(1 for r in requests_list if r["status"] == "pending"),
        "report": report,
        "audit_logs": audit_logs,
        "audit_chain_status": {
            "valid": True,
            "checked": len(audit_logs),
            "legacy_unhashed": 0,
            "reason": f"Chuỗi băm hợp lệ ({len(audit_logs)} bản ghi mẫu).",
        },
        "reward_tasks": [
            {
                "id": "task_01",
                "child_id": "child_01",
                "title": "Hoàn thành 5 bài Toán trên OLM",
                "reward_minutes": 15,
                "status": "assigned",
                "child_note": "",
                "parent_note": "",
                "created_at": "2026-12-05T08:00:00Z",
                "submitted_at": None,
                "decided_at": None,
            }
        ],
        "totp_enabled": False,
        "totp_setup_secret": None,
        "totp_setup_uri": None,
    }


def mount_dashboard(fastapi_app: Any) -> None:  # pragma: no cover - cần FastAPI từ TV2
    """Gắn static files của Dashboard vào ứng dụng FastAPI của Thành viên 2."""
    from fastapi.staticfiles import StaticFiles

    fastapi_app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
