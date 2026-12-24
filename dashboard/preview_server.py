"""Server xem trước độc lập cho OGK Dashboard (chỉ dùng stdlib + Jinja2).

Giúp chạy thử toàn bộ giao diện Phụ huynh & Màn hình Trẻ (responsive mobile)
ngay lập tức mà không cần khởi chạy OGK-Server (FastAPI).

Chạy:
    python dashboard/preview_server.py
Sau đó mở: http://127.0.0.1:8000
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import mimetypes
from pathlib import Path
import secrets
import sys
import threading
from typing import Any, Dict
from urllib.parse import parse_qs, urlparse

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from dashboard.app_adapter import (
    STATIC_DIR,
    CSRFManager,
    DashboardRenderer,
    build_demo_context,
    export_weekly_report_csv,
    parse_policy_form,
)

RENDERER = DashboardRenderer()
CSRF = CSRFManager()
STATE_LOCK = threading.Lock()
STATE: Dict[str, Any] = build_demo_context()
STATE["csrf_token"] = CSRF.generate_token()
STATE["user"] = "parent_demo"
STATE["role"] = "parent"
STATE["enroll_code"] = None
STATE["flash_message"] = None
STATE["flash_level"] = "info"

MAX_POST_BYTES = 1_048_576
PREVIEW_CSP = (
    "default-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "script-src 'self' 'unsafe-hashes' 'sha256-osjxnKEPL/pQJbFk1dKsF7PYFmTyMWGmVSiL9inhxJY='; "
    "img-src 'self' data:; "
    "frame-ancestors 'none'; "
    "base-uri 'self'"
)


class PreviewHandler(BaseHTTPRequestHandler):
    def _send_security_headers(self, *, cache_control: str = "no-store") -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        self.send_header("Content-Security-Policy", PREVIEW_CSP)
        if cache_control:
            self.send_header("Cache-Control", cache_control)

    def _send_html(self, html: str, status: int = HTTPStatus.OK) -> None:
        body = html.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self._send_security_headers()
        self.end_headers()
        self.wfile.write(body)

    def _redirect(self, location: str) -> None:
        self.send_response(HTTPStatus.SEE_OTHER)
        self.send_header("Location", location)
        self._send_security_headers()
        self.end_headers()

    def _serve_static(self, rel_path: str) -> None:
        static_root = STATIC_DIR.resolve()
        target = (static_root / rel_path.lstrip("/")).resolve()
        if not target.is_relative_to(static_root) or not target.is_file():
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        ctype, _ = mimetypes.guess_type(str(target))
        data = target.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", ctype or "application/octet-stream")
        self.send_header("Content-Length", str(len(data)))
        self._send_security_headers(cache_control="public, max-age=300")
        self.end_headers()
        self.wfile.write(data)

    def _select_child_locked(self, query: Dict[str, list[str]]) -> None:
        cid = query.get("child_id", [None])[0]
        if cid:
            for ch in STATE["children"]:
                if ch["child_id"] == cid:
                    STATE["selected_child"] = ch
                    STATE["selected_child_id"] = cid
                    break

    def _pop_flash_locked(self) -> Dict[str, Any]:
        msg = STATE.get("flash_message")
        lvl = STATE.get("flash_level", "info")
        STATE["flash_message"] = None
        STATE["flash_level"] = "info"
        return {"flash_message": msg, "flash_level": lvl}

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)

        if path.startswith("/static/"):
            self._serve_static(path[len("/static/"):])
            return

        with STATE_LOCK:
            self._select_child_locked(query)
            if path in ("/", "/dashboard"):
                ctx = {**STATE, **self._pop_flash_locked(), "active_tab": "overview"}
                html = RENDERER.render("parent_dashboard.html", ctx)
                self._send_html(html)
                return

            if path == "/login":
                ctx = {**STATE, **self._pop_flash_locked(), "user": None, "role": None}
                html = RENDERER.render("login.html", ctx)
                self._send_html(html)
                return

            if path == "/dashboard/policy":
                ctx = {**STATE, **self._pop_flash_locked(), "active_tab": "policy"}
                html = RENDERER.render("policy.html", ctx)
                self._send_html(html)
                return

            if path == "/dashboard/requests":
                ctx = {**STATE, **self._pop_flash_locked(), "active_tab": "requests"}
                html = RENDERER.render("requests.html", ctx)
                self._send_html(html)
                return

            if path == "/dashboard/rewards":
                ctx = {**STATE, **self._pop_flash_locked(), "active_tab": "rewards"}
                html = RENDERER.render("rewards.html", ctx)
                self._send_html(html)
                return

            if path == "/dashboard/reports":
                ctx = {**STATE, **self._pop_flash_locked(), "active_tab": "reports"}
                html = RENDERER.render("reports.html", ctx)
                self._send_html(html)
                return

            if path == "/dashboard/security":
                ctx = {**STATE, **self._pop_flash_locked(), "active_tab": "security"}
                html = RENDERER.render("security.html", ctx)
                self._send_html(html)
                return

            if path == "/dashboard/reports/export.csv":
                csv_data = export_weekly_report_csv(STATE["selected_child"]["name"], STATE["report"]).encode("utf-8-sig")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/csv; charset=utf-8")
                self.send_header("Content-Disposition", 'attachment; filename="ogk_weekly_report.csv"')
                self.send_header("Content-Length", str(len(csv_data)))
                self._send_security_headers()
                self.end_headers()
                self.wfile.write(csv_data)
                return

            if path == "/child-view":
                ctx = {
                    **STATE,
                    **self._pop_flash_locked(),
                    "role": "child-view",
                    "user": "child_demo",
                    "child": STATE["selected_child"],
                }
                html = RENDERER.render("child_view.html", ctx)
                self._send_html(html)
                return

        self.send_error(HTTPStatus.NOT_FOUND)

    def do_POST(self) -> None:
        raw_len = self.headers.get("Content-Length", "0")
        try:
            length = int(raw_len)
        except ValueError:
            self.send_error(HTTPStatus.BAD_REQUEST, "Invalid Content-Length")
            return
        if length < 0:
            self.send_error(HTTPStatus.BAD_REQUEST, "Invalid Content-Length")
            return
        if length > MAX_POST_BYTES:
            self.send_error(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "Payload too large")
            return

        raw_body = self.rfile.read(length).decode("utf-8", errors="replace")
        form = parse_qs(raw_body)
        flat = {k: v[0] if len(v) == 1 else v for k, v in form.items()}
        path = urlparse(self.path).path
        parts = [p for p in path.split("/") if p]

        with STATE_LOCK:
            if not CSRF.verify_token(STATE["csrf_token"], flat.get("csrf_token")):
                self.send_error(HTTPStatus.FORBIDDEN, "Invalid CSRF token")
                return

            if path == "/auth/login":
                username = str(flat.get("username", "parent_demo"))
                if "child" in username.lower():
                    STATE["user"] = username
                    STATE["role"] = "child-view"
                    self._redirect("/child-view")
                else:
                    STATE["user"] = username
                    STATE["role"] = "parent"
                    self._redirect("/dashboard")
                return

            if path == "/auth/logout":
                self._redirect("/login")
                return

            if path == "/dashboard/children":
                name = str(flat.get("display_name", "")).strip()[:60]
                age_group = str(flat.get("age_group", "6-11"))
                if not name or age_group not in ("6-11", "12-15"):
                    STATE["flash_message"] = "Cần tên trẻ và nhóm tuổi hợp lệ."
                    STATE["flash_level"] = "danger"
                    self._redirect("/dashboard")
                    return
                new_child = {
                    "child_id": f"child_{len(STATE['children']) + 1:02d}",
                    "owner_id": "parent_01",
                    "name": name,
                    "age_group": age_group,
                    "used_minutes": 0,
                    "quota_minutes": 90 if age_group == "6-11" else 120,
                    "remaining_minutes": 90 if age_group == "6-11" else 120,
                    "reward_bonus_minutes": 0,
                    "parent_paused": False,
                    "parent_pause_until": None,
                }
                STATE["children"].append(new_child)
                STATE["selected_child"] = new_child
                STATE["selected_child_id"] = new_child["child_id"]
                STATE["flash_message"] = f"Đã tạo hồ sơ {name}."
                STATE["flash_level"] = "success"
                self._redirect(f"/dashboard?child_id={new_child['child_id']}")
                return

            if len(parts) == 4 and parts[0] == "dashboard" and parts[1] == "children" and parts[3] == "pause":
                cid = parts[2]
                mode = str(flat.get("mode", "pause"))
                target_child = next((c for c in STATE["children"] if c["child_id"] == cid), STATE["selected_child"])
                if mode == "resume":
                    target_child["parent_paused"] = False
                    target_child["parent_pause_until"] = None
                    STATE["flash_message"] = "Đã tắt chế độ tạm nghỉ — tiếp tục kiểm soát bình thường."
                else:
                    until = (datetime.now(timezone.utc) + timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
                    target_child["parent_paused"] = True
                    target_child["parent_pause_until"] = until
                    STATE["flash_message"] = f"Đã bật chế độ Tạm nghỉ 2 giờ đến {until}."
                STATE["flash_level"] = "success"
                self._redirect(f"/dashboard?child_id={target_child['child_id']}")
                return

            if len(parts) == 4 and parts[0] == "dashboard" and parts[1] == "children" and parts[3] == "wipe":
                STATE["report"]["blocked_count"] = 0
                STATE["report"]["top_apps"] = []
                STATE["report"]["top_domains"] = []
                for day in STATE["report"].get("daily_usage", []):
                    day["minutes"] = 0
                STATE["report"]["max_daily_minutes"] = 0
                STATE["selected_child"]["used_minutes"] = 0
                STATE["selected_child"]["remaining_minutes"] = STATE["selected_child"]["quota_minutes"]
                STATE["requests_list"] = []
                STATE["pending_requests_count"] = 0
                STATE["flash_message"] = (
                    "Đã xóa toàn bộ dữ liệu trên Server và gửi lệnh WIPE_LOCAL_DATA tới Agent (giữ nguyên ghép đôi)."
                )
                STATE["flash_level"] = "success"
                self._redirect("/dashboard/reports")
                return

            if path == "/dashboard/enroll/code":
                STATE["enroll_code"] = secrets.token_hex(4).upper()
                STATE["enroll_ttl_sec"] = 600
                STATE["flash_message"] = f"Đã tạo mã ghép đôi {STATE['enroll_code']} (hạn 10 phút)."
                STATE["flash_level"] = "success"
                self._redirect("/dashboard")
                return

            if len(parts) == 3 and parts[0] == "dashboard" and parts[1] == "commands":
                cmd = flat.get("command", "")
                STATE["flash_message"] = f"Đã đẩy lệnh khẩn {cmd} qua WebSocket (< 5s)."
                STATE["flash_level"] = "success"
                self._redirect("/dashboard")
                return

            if len(parts) == 4 and parts[0] == "dashboard" and parts[1] == "devices" and parts[3] == "revoke":
                dev_id = parts[2]
                STATE["devices"] = [d for d in STATE["devices"] if d["device_id"] != dev_id]
                STATE["flash_message"] = f"Đã thu hồi thiết bị {dev_id} thành công."
                STATE["flash_level"] = "info"
                self._redirect("/dashboard")
                return

            if path == "/dashboard/policy":
                try:
                    form_payload = dict(flat)
                    form_payload["blocked_categories"] = form.get("blocked_categories", [])
                    STATE["policy"] = parse_policy_form(form_payload, STATE["policy"])
                    STATE["flash_message"] = f"Đã lưu Chính sách v{STATE['policy']['policy_version']} & ký HMAC."
                    STATE["flash_level"] = "success"
                except ValueError as exc:
                    STATE["flash_message"] = f"Lỗi dữ liệu: {exc}"
                    STATE["flash_level"] = "danger"
                self._redirect("/dashboard/policy")
                return

            if len(parts) == 4 and parts[0] == "dashboard" and parts[1] == "requests" and parts[3] == "decide":
                req_id = parts[2]
                decision = str(flat.get("decision", "approved"))
                note = str(flat.get("note", ""))
                for r in STATE["requests_list"]:
                    if r["id"] == req_id:
                        r["status"] = decision
                        r["parent_note"] = note
                STATE["pending_requests_count"] = sum(1 for r in STATE["requests_list"] if r["status"] == "pending")
                STATE["flash_message"] = f"Đã cập nhật yêu cầu {req_id}: {decision}."
                STATE["flash_level"] = "success"
                self._redirect("/dashboard/requests")
                return

            if path == "/dashboard/rewards":
                title = str(flat.get("title", "")).strip()[:120]
                try:
                    minutes = int(flat.get("reward_minutes", "15"))
                except ValueError:
                    minutes = 0
                if not title or not (5 <= minutes <= 120):
                    STATE["flash_message"] = "Cần tên nhiệm vụ và số phút thưởng 5–120."
                    STATE["flash_level"] = "danger"
                else:
                    STATE["reward_tasks"].insert(
                        0,
                        {
                            "id": f"task_{secrets.token_hex(3)}",
                            "child_id": STATE["selected_child_id"],
                            "title": title,
                            "reward_minutes": minutes,
                            "status": "assigned",
                            "child_note": "",
                            "parent_note": "",
                            "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "submitted_at": None,
                            "decided_at": None,
                        },
                    )
                    STATE["flash_message"] = f"Đã giao nhiệm vụ '{title}' (+{minutes} phút)."
                    STATE["flash_level"] = "success"
                self._redirect("/dashboard/rewards")
                return

            if len(parts) == 4 and parts[0] == "dashboard" and parts[1] == "rewards" and parts[3] == "decide":
                task_id = parts[2]
                decision = str(flat.get("decision", "approved"))
                note = str(flat.get("note", ""))
                for t in STATE["reward_tasks"]:
                    if t["id"] == task_id and t["status"] in ("assigned", "submitted"):
                        t["status"] = decision
                        t["parent_note"] = note
                        t["decided_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                        if decision == "approved":
                            bonus = int(t["reward_minutes"])
                            STATE["selected_child"]["reward_bonus_minutes"] = (
                                STATE["selected_child"].get("reward_bonus_minutes", 0) + bonus
                            )
                            STATE["selected_child"]["quota_minutes"] += bonus
                            STATE["selected_child"]["remaining_minutes"] += bonus
                STATE["flash_message"] = f"Đã cập nhật nhiệm vụ {task_id}."
                STATE["flash_level"] = "success"
                self._redirect("/dashboard/rewards")
                return

            if len(parts) == 4 and parts[0] == "dashboard" and parts[1] == "rewards" and parts[3] == "delete":
                task_id = parts[2]
                STATE["reward_tasks"] = [
                    t for t in STATE["reward_tasks"] if not (t["id"] == task_id and t["status"] != "approved")
                ]
                STATE["flash_message"] = f"Đã xóa nhiệm vụ {task_id}."
                STATE["flash_level"] = "info"
                self._redirect("/dashboard/rewards")
                return

            if len(parts) == 4 and parts[0] == "child-view" and parts[1] == "rewards" and parts[3] == "submit":
                task_id = parts[2]
                note = str(flat.get("note", ""))
                for t in STATE["reward_tasks"]:
                    if t["id"] == task_id and t["status"] == "assigned":
                        t["status"] = "submitted"
                        t["child_note"] = note
                        t["submitted_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                STATE["flash_message"] = "Em đã báo hoàn thành nhiệm vụ — chờ Ba/Mẹ duyệt nhé!"
                STATE["flash_level"] = "success"
                self._redirect("/child-view")
                return

            if path == "/dashboard/security/totp/setup":
                STATE["totp_setup_secret"] = "JBSWY3DPEHPK3PXP"
                STATE["totp_setup_uri"] = "otpauth://totp/OGK:parent_demo?secret=JBSWY3DPEHPK3PXP&issuer=OGK"
                STATE["flash_message"] = "Đã tạo khóa bí mật TOTP mẫu (chế độ xem trước)."
                STATE["flash_level"] = "info"
                self._redirect("/dashboard/security")
                return

            if path == "/dashboard/security/totp/enable":
                STATE["totp_enabled"] = True
                STATE["totp_setup_secret"] = None
                STATE["totp_setup_uri"] = None
                STATE["flash_message"] = "Đã bật 2FA (chế độ xem trước)."
                STATE["flash_level"] = "success"
                self._redirect("/dashboard/security")
                return

            if path == "/dashboard/security/totp/disable":
                STATE["totp_enabled"] = False
                STATE["flash_message"] = "Đã tắt 2FA (chế độ xem trước)."
                STATE["flash_level"] = "info"
                self._redirect("/dashboard/security")
                return

            if path == "/dashboard/admin/purge":
                if STATE.get("role") != "admin":
                    self.send_error(HTTPStatus.FORBIDDEN, "Admin role required")
                    return
                STATE["flash_message"] = "Đã chạy dọn dữ liệu quá hạn 90 ngày (chế độ xem trước)."
                STATE["flash_level"] = "info"
                self._redirect("/dashboard/reports")
                return

        self.send_error(HTTPStatus.NOT_FOUND)


def main() -> None:
    host, port = "127.0.0.1", 8000
    server = ThreadingHTTPServer((host, port), PreviewHandler)
    print(f"OGK Dashboard Preview đang chạy tại http://{host}:{port}")
    print("  - Phụ huynh : http://127.0.0.1:8000/dashboard")
    print("  - Góc nhìn trẻ: http://127.0.0.1:8000/child-view")
    print("  - Đăng nhập : http://127.0.0.1:8000/login")
    print("Nhấn Ctrl+C để dừng.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
