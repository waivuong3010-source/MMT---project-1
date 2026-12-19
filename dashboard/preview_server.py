"""Server xem trước độc lập cho OGK Dashboard (chỉ dùng stdlib + Jinja2).

Giúp chạy thử toàn bộ giao diện Phụ huynh & Màn hình Trẻ (responsive mobile)
ngay lập tức trước khi Thành viên 2 hoàn thiện OGK-Server (FastAPI).

Chạy:
    python dashboard/preview_server.py
Sau đó mở: http://127.0.0.1:8000
"""

from __future__ import annotations

import mimetypes
import sys
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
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
STATE: Dict[str, Any] = build_demo_context()
STATE["csrf_token"] = CSRF.generate_token()
STATE["user"] = "parent_demo"
STATE["role"] = "parent"
STATE["enroll_code"] = None
STATE["flash_message"] = None
STATE["flash_level"] = "info"


class PreviewHandler(BaseHTTPRequestHandler):
    def _send_html(self, html: str, status: int = HTTPStatus.OK) -> None:
        body = html.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _redirect(self, location: str) -> None:
        self.send_response(HTTPStatus.SEE_OTHER)
        self.send_header("Location", location)
        self.end_headers()

    def _serve_static(self, rel_path: str) -> None:
        target = (STATIC_DIR / rel_path.lstrip("/")).resolve()
        if not str(target).startswith(str(STATIC_DIR.resolve())) or not target.is_file():
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        ctype, _ = mimetypes.guess_type(str(target))
        data = target.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", ctype or "application/octet-stream")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _select_child(self, query: Dict[str, list[str]]) -> None:
        cid = query.get("child_id", [None])[0]
        if cid:
            for ch in STATE["children"]:
                if ch["child_id"] == cid:
                    STATE["selected_child"] = ch
                    STATE["selected_child_id"] = cid
                    break

    def _pop_flash(self) -> Dict[str, Any]:
        msg = STATE.pop("flash_message", None)
        lvl = STATE.pop("flash_level", "info")
        STATE["flash_message"] = None
        STATE["flash_level"] = "info"
        return {"flash_message": msg, "flash_level": lvl}

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)
        self._select_child(query)

        if path.startswith("/static/"):
            self._serve_static(path[len("/static/"):])
            return

        if path in ("/", "/dashboard"):
            ctx = {**STATE, **self._pop_flash(), "active_tab": "overview"}
            self._send_html(RENDERER.render("parent_dashboard.html", ctx))
            return

        if path == "/login":
            ctx = {**STATE, **self._pop_flash(), "user": None, "role": None}
            self._send_html(RENDERER.render("login.html", ctx))
            return

        if path == "/dashboard/policy":
            ctx = {**STATE, **self._pop_flash(), "active_tab": "policy"}
            self._send_html(RENDERER.render("policy.html", ctx))
            return

        if path == "/dashboard/requests":
            ctx = {**STATE, **self._pop_flash(), "active_tab": "requests"}
            self._send_html(RENDERER.render("requests.html", ctx))
            return

        if path == "/dashboard/reports":
            ctx = {**STATE, **self._pop_flash(), "active_tab": "reports"}
            self._send_html(RENDERER.render("reports.html", ctx))
            return

        if path == "/dashboard/reports/export.csv":
            csv_data = export_weekly_report_csv(STATE["selected_child"]["name"], STATE["report"]).encode("utf-8-sig")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/csv; charset=utf-8")
            self.send_header("Content-Disposition", 'attachment; filename="ogk_weekly_report.csv"')
            self.send_header("Content-Length", str(len(csv_data)))
            self.end_headers()
            self.wfile.write(csv_data)
            return

        if path == "/child-view":
            ctx = {
                **STATE,
                **self._pop_flash(),
                "role": "child-view",
                "user": "child_demo",
                "child": STATE["selected_child"],
            }
            self._send_html(RENDERER.render("child_view.html", ctx))
            return

        self.send_error(HTTPStatus.NOT_FOUND)

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        raw_body = self.rfile.read(length).decode("utf-8")
        form = parse_qs(raw_body)
        flat = {k: v[0] if len(v) == 1 else v for k, v in form.items()}
        path = urlparse(self.path).path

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
            }
            STATE["children"].append(new_child)
            STATE["selected_child"] = new_child
            STATE["selected_child_id"] = new_child["child_id"]
            STATE["flash_message"] = f"Đã tạo hồ sơ {name}."
            STATE["flash_level"] = "success"
            self._redirect(f"/dashboard?child_id={new_child['child_id']}")
            return

        if path == "/dashboard/enroll/code":
            import secrets
            STATE["enroll_code"] = secrets.token_hex(4).upper()
            STATE["enroll_ttl_sec"] = 600
            STATE["flash_message"] = f"Đã tạo mã ghép đôi {STATE['enroll_code']} (hạn 10 phút)."
            STATE["flash_level"] = "success"
            self._redirect("/dashboard")
            return

        if path.startswith("/dashboard/commands/"):
            cmd = flat.get("command", "")
            STATE["flash_message"] = f"Đã đẩy lệnh khẩn {cmd} qua WebSocket (< 5s)."
            STATE["flash_level"] = "success"
            self._redirect("/dashboard")
            return

        if path.endswith("/revoke"):
            STATE["flash_message"] = "Đã thu hồi thiết bị thành công."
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

        if path.startswith("/dashboard/requests/") and path.endswith("/decide"):
            req_id = path.split("/")[3]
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

        if path.endswith("/wipe"):
            STATE["report"]["blocked_count"] = 0
            STATE["report"]["top_apps"] = []
            STATE["report"]["top_domains"] = []
            STATE["flash_message"] = "Đã xóa toàn bộ dữ liệu trên Server và gửi lệnh WIPE_LOCAL_DATA tới Agent."
            STATE["flash_level"] = "success"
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
