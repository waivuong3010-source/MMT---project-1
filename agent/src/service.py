"""Windows Service (LocalSystem), kênh IPC cục bộ và điều phối lõi OGK-Agent."""

from __future__ import annotations

from collections import deque
import asyncio
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import platform
import secrets
import sys
import threading
import time
from typing import Any, Callable

from src.app_controller import AppController
from src.dns_proxy import DNSProxyEngine, LocalDNSProxyServer
from src.local_store import LocalStore
from src.policy_enforcer import PolicyEnforcer
from src.screen_time import ScreenTimeStatus, ScreenTimeTracker
from src.sync_client import SyncClient

DEFAULT_IPC_PORT = 52111
TRAY_WATCHDOG_TIMEOUT_SEC = 45.0


class AgentIPCState:
    """Trạng thái chia sẻ qua IPC giữa Service (LocalSystem) và Tray UI (User)."""

    def __init__(self, ipc_token: str) -> None:
        self.ipc_token = ipc_token
        self._lock = threading.Lock()
        self.last_tray_heartbeat: float = time.monotonic()
        self.tray_seen: bool = False
        self.screen_status: dict[str, Any] = {
            "used_seconds": 0,
            "quota_seconds": 5400,
            "remaining_seconds": 5400,
            "should_lock": False,
            "lock_reason": "",
            "grace_remaining_seconds": 0,
            "clock_tampered": False,
        }
        self.notifications: deque[dict[str, str]] = deque(maxlen=50)
        self.child_requests: deque[dict[str, Any]] = deque(maxlen=50)

    def update_status(self, status: ScreenTimeStatus) -> None:
        with self._lock:
            self.screen_status = {
                "used_seconds": status.used_seconds,
                "quota_seconds": status.quota_seconds,
                "remaining_seconds": status.remaining_seconds,
                "should_lock": status.should_lock,
                "lock_reason": status.lock_reason,
                "grace_remaining_seconds": status.grace_remaining_seconds,
                "clock_tampered": status.clock_tampered,
            }

    def push_notification(self, kind: str, title: str, message: str) -> None:
        with self._lock:
            self.notifications.append({"kind": kind, "title": title, "message": message})

    def pop_notifications(self) -> list[dict[str, str]]:
        with self._lock:
            items = list(self.notifications)
            self.notifications.clear()
            return items

    def record_tray_heartbeat(self) -> None:
        with self._lock:
            self.tray_seen = True
            self.last_tray_heartbeat = time.monotonic()

    def is_tray_alive(self, timeout_sec: float = TRAY_WATCHDOG_TIMEOUT_SEC) -> bool:
        """Kiểm tra Tray UI có đang chạy & hiển thị icon hay không (chống lạm dụng F5)."""
        with self._lock:
            return (time.monotonic() - self.last_tray_heartbeat) <= timeout_sec


def start_ipc_server(
    ipc_state: AgentIPCState,
    host: str = "127.0.0.1",
    port: int = DEFAULT_IPC_PORT,
    on_child_request: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    on_transparency: Callable[[], dict[str, Any]] | None = None,
    on_uninstall: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    on_enroll: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    on_tray_hidden: Callable[[], None] | None = None,
) -> ThreadingHTTPServer:
    """Khởi chạy HTTP IPC cục bộ bảo vệ bằng X-OGK-Token."""

    class IPCHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return  # Tắt log console mặc định

        def _authorized(self) -> bool:
            token = self.headers.get("X-OGK-Token") or self.headers.get("X-OGK-Local-Token") or ""
            return secrets.compare_digest(token, ipc_state.ipc_token)

        def _send_json(self, code: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            if not self._authorized():
                self._send_json(401, {"error": "unauthorized"})
                return
            if self.path == "/ipc/status":
                with ipc_state._lock:
                    status = dict(ipc_state.screen_status)
                status["notifications"] = ipc_state.pop_notifications()
                self._send_json(200, status)
                return
            if self.path == "/ipc/transparency":
                if on_transparency is not None:
                    self._send_json(200, on_transparency())
                else:
                    with ipc_state._lock:
                        st = dict(ipc_state.screen_status)
                    self._send_json(
                        200,
                        {
                            "ok": True,
                            "used_minutes": int(st.get("used_seconds", 0)) // 60,
                            "quota_minutes": int(st.get("quota_seconds", 5400)) // 60,
                            "remaining_minutes": int(st.get("remaining_seconds", 5400)) // 60,
                            "top_apps": [],
                            "top_domains": [],
                            "blocked_count": 0,
                            "audit_logs": [],
                        },
                    )
                return
            self._send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:  # noqa: N802
            if not self._authorized():
                self._send_json(401, {"error": "unauthorized"})
                return
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b"{}"
            data = json.loads(raw.decode("utf-8"))

            if self.path == "/ipc/tray-heartbeat":
                if data.get("icon_visible") is False:
                    if on_tray_hidden is not None:
                        on_tray_hidden()
                    self._send_json(200, {"ok": True, "service_action": "STOP_SERVICE_ANTI_ABUSE"})
                    return
                ipc_state.record_tray_heartbeat()
                self._send_json(200, {"ok": True, "service_action": "CONTINUE"})
                return
            if self.path in ("/ipc/request", "/ipc/requests/extra-time", "/ipc/requests/false-positive"):
                payload = dict(data)
                if self.path == "/ipc/requests/extra-time":
                    payload["kind"] = "extra_time"
                elif self.path == "/ipc/requests/false-positive":
                    payload["kind"] = "false_positive"
                with ipc_state._lock:
                    ipc_state.child_requests.append(payload)
                if on_child_request is not None:
                    res = on_child_request(payload)
                    self._send_json(200 if res.get("ok") else 502, res)
                    return
                self._send_json(202, {"ok": True, "queued": True})
                return
            if self.path == "/ipc/uninstall":
                if on_uninstall is not None:
                    res = on_uninstall(data)
                    self._send_json(200 if res.get("ok") else 403, res)
                    return
                self._send_json(503, {"ok": False, "error": "Chưa kết nối OGK-Server."})
                return
            if self.path == "/ipc/enroll":
                if on_enroll is not None:
                    res = on_enroll(data)
                    self._send_json(200 if res.get("ok") else 400, res)
                    return
                self._send_json(503, {"ok": False, "error": "Chưa cấu hình SyncClient."})
                return
            self._send_json(404, {"error": "not_found"})

    server = ThreadingHTTPServer((host, port), IPCHandler)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    return server


class AgentCoordinator:
    """Điều phối các module lõi của OGK-Agent trong vòng lặp chính."""

    def __init__(
        self,
        store: LocalStore,
        enforcer: PolicyEnforcer,
        sync_client: SyncClient | None = None,
        ipc_port: int = DEFAULT_IPC_PORT,
        dns_port: int = 53,
        tray_timeout_sec: float = TRAY_WATCHDOG_TIMEOUT_SEC,
        enable_dns: bool = True,
    ) -> None:
        self.store = store
        self.enforcer = enforcer
        self.sync_client = sync_client
        self.tray_timeout_sec = tray_timeout_sec
        self.stop_event = threading.Event()

        ipc_token = os.environ.get("OGK_IPC_TOKEN") or store.get_state("ipc_token") or secrets.token_hex(24)
        store.set_state("ipc_token", ipc_token)
        # Ghi ipc_token vào thư mục chỉ-đọc cho Users (tránh mở quyền trên C:\ProgramData\OGK-Agent)
        ipc_token_file = Path(
            os.environ.get("OGK_IPC_TOKEN_FILE", r"C:\ProgramData\OGK-Agent-IPC\ipc_token.txt")
        )
        try:
            ipc_token_file.parent.mkdir(parents=True, exist_ok=True)
            ipc_token_file.write_text(ipc_token, encoding="utf-8")
        except OSError:
            pass
        self.ipc_state = AgentIPCState(ipc_token)
        self._ipc_server: ThreadingHTTPServer | None = None
        self._ipc_port = ipc_port
        self._ws_thread: threading.Thread | None = None

        self.tracker = ScreenTimeTracker(store, enforcer)
        self.app_controller = AppController(
            store,
            enforcer,
            on_block=lambda name, reason: self.ipc_state.push_notification(
                "blocked_app", f"Đã chặn {name}", reason
            ),
        )
        self.dns_engine = DNSProxyEngine(
            store,
            enforcer,
            on_block=lambda domain, reason: self.ipc_state.push_notification(
                "blocked_domain", f"Đã chặn {domain}", reason
            ),
        )
        self._sync_dns_categories_from_policy()
        self.dns_server = (
            LocalDNSProxyServer(self.dns_engine, host="127.0.0.1", port=dns_port)
            if enable_dns
            else None
        )

    def _sync_dns_categories_from_policy(self) -> None:
        """Đồng bộ danh sách category_blocked_domains từ Policy hiện hành sang DNS Proxy."""
        pol = self.enforcer.current_policy
        if pol and isinstance(pol.get("category_blocked_domains"), list):
            self.dns_engine.set_category_domains(set(pol["category_blocked_domains"]))

    def _forward_child_request(self, data: dict[str, Any]) -> dict[str, Any]:
        if self.sync_client is None:
            return {"ok": True, "queued": True}
        try:
            kind = str(data.get("kind", "extra_time"))
            return self.sync_client.submit_child_request(
                kind=kind,
                requested_minutes=data.get("requested_minutes"),
                subject=data.get("subject"),
                reason=str(data.get("reason", "")),
            )
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def _forward_uninstall(self, data: dict[str, Any]) -> dict[str, Any]:
        if self.sync_client is None:
            return {"ok": False, "error": "Chưa kết nối OGK-Server."}
        try:
            return self.sync_client.request_lawful_uninstall(
                parent_password=str(data.get("parent_password", "")),
                reason=str(data.get("reason", "")),
            )
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def _start_ws_thread_if_ready(self) -> None:
        if (
            self.sync_client is not None
            and self.store.get_state("access_token")
            and (self._ws_thread is None or not self._ws_thread.is_alive())
        ):
            self._ws_thread = threading.Thread(
                target=lambda: asyncio.run(
                    self.sync_client.listen_commands_ws(self.handle_remote_command, self.stop_event)
                ),
                daemon=True,
            )
            self._ws_thread.start()

    def _handle_ipc_enroll(self, data: dict[str, Any]) -> dict[str, Any]:
        code = str(data.get("code", "")).strip().upper()
        if len(code) < 8:
            return {"ok": False, "error": "Mã ghép đôi phải gồm 8 ký tự."}
        server_url = str(data.get("server_url", "")).strip()
        if server_url and (self.sync_client is None or server_url.rstrip("/") != self.sync_client._base_url):
            ca_path = Path(__file__).resolve().parents[1] / "certs" / "ca.crt"
            use_local_ca = server_url.startswith(("https://localhost", "https://127.0.0.1"))
            self.sync_client = SyncClient(
                server_url,
                self.store,
                self.enforcer,
                ca_cert_path=ca_path if (use_local_ca and ca_path.exists()) else None,
            )
        if self.sync_client is None:
            return {"ok": False, "error": "Chưa cấu hình OGK_SERVER_URL."}
        try:
            fp = f"win-{platform.node()}-{platform.machine()}-{platform.version()}"[:128]
            res = self.sync_client.enroll(code, fp)
            self.sync_client.fetch_policy()
            self._sync_dns_categories_from_policy()
            self._start_ws_thread_if_ready()
            return {
                "ok": True,
                "device_id": res.get("device_id", ""),
                "child_id": res.get("child_id", ""),
            }
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def handle_remote_command(self, cmd: dict[str, Any]) -> None:
        """Xử lý lệnh khẩn nhận qua WebSocket hoặc Heartbeat."""
        action = str(cmd.get("action", "")).upper()
        if action == "LOCK_NOW":
            self.tracker.set_force_locked(True)
        elif action == "UNLOCK_NOW":
            self.tracker.set_force_locked(False)
        elif action == "ADD_15_MIN":
            self.tracker.add_bonus_minutes(15)
        elif action == "WIPE_LOCAL_DATA":
            self.store.wipe_all()

    def step_once(self) -> bool:
        """Chạy 1 chu kỳ kiểm tra. Trả về False nếu Tray UI mất tín hiệu (F5)."""
        status, warnings = self.tracker.tick()
        self.ipc_state.update_status(status)
        for w in warnings:
            self.ipc_state.push_notification(
                "quota_warning",
                f"Còn {w} phút sử dụng",
                f"Máy sẽ tự khóa sau {w} phút nữa (có 60 giây ân hạn để lưu bài).",
            )

        self.app_controller.scan_and_enforce()

        if self.ipc_state.tray_seen and not self.ipc_state.is_tray_alive(self.tray_timeout_sec):
            # Yêu cầu chống lạm dụng F5: Tray UI không còn hiển thị -> tự dừng Service
            self.stop_event.set()
            return False

        return True

    def start(self) -> None:
        self._ipc_server = start_ipc_server(
            self.ipc_state,
            port=self._ipc_port,
            on_child_request=self._forward_child_request,
            on_uninstall=self._forward_uninstall,
            on_enroll=self._handle_ipc_enroll,
            on_tray_hidden=lambda: self.stop_event.set(),
        )
        if self.dns_server is not None:
            self.dns_server.start()
        self._start_ws_thread_if_ready()

    def stop(self) -> None:
        self.stop_event.set()
        if self.dns_server is not None:
            self.dns_server.stop()
        if self._ipc_server is not None:
            self._ipc_server.shutdown()
            self._ipc_server.server_close()

    def run_forever(self) -> None:
        self.start()
        last_heartbeat = 0.0
        try:
            while not self.stop_event.is_set():
                if not self.step_once():
                    break
                now = time.monotonic()
                if self.sync_client and (now - last_heartbeat) >= 60.0:
                    last_heartbeat = now
                    try:
                        hb = self.sync_client.heartbeat(
                            int(self.ipc_state.screen_status["used_seconds"]),
                            bool(self.ipc_state.screen_status["should_lock"]),
                        )
                        self._sync_dns_categories_from_policy()
                        if "server_utc_ts" in hb:
                            self.tracker.sync_server_time(float(hb["server_utc_ts"]))
                        for cmd in hb.get("pending_commands", []):
                            self.handle_remote_command(cmd)
                        self.sync_client.flush_events()
                    except Exception:
                        pass
                self.stop_event.wait(2.0)
        finally:
            self.stop()


def _build_default_coordinator() -> AgentCoordinator:
    hmac_secret = os.environ.get("OGK_HMAC_SECRET", "dev-lab-hmac-secret")
    server_url = os.environ.get("OGK_SERVER_URL", "https://localhost:8443")
    ca_path = Path(__file__).resolve().parents[1] / "certs" / "ca.crt"
    store = LocalStore()
    enforcer = PolicyEnforcer(store, hmac_secret)
    sync_client = SyncClient(
        server_url,
        store,
        enforcer,
        ca_cert_path=ca_path if ca_path.exists() else None,
    )
    return AgentCoordinator(store=store, enforcer=enforcer, sync_client=sync_client)


if sys.platform == "win32":
    try:
        import servicemanager
        import win32event
        import win32service
        import win32serviceutil

        class OGKWindowsService(win32serviceutil.ServiceFramework):
            _svc_name_ = "OGKAgent"
            _svc_display_name_ = "OGK Child Safety Agent"
            _svc_description_ = (
                "Công cụ đồng hành quản lý thời gian sử dụng máy tính và lọc DNS cho trẻ em."
            )

            def __init__(self, args: Any) -> None:
                super().__init__(args)
                self._stop_event = win32event.CreateEvent(None, 0, 0, None)
                self._coordinator: AgentCoordinator | None = None

            def SvcStop(self) -> None:  # noqa: N802
                self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
                win32event.SetEvent(self._stop_event)
                if self._coordinator is not None:
                    self._coordinator.stop()

            def SvcDoRun(self) -> None:  # noqa: N802
                servicemanager.LogMsg(
                    servicemanager.EVENTLOG_INFORMATION_TYPE,
                    servicemanager.PYS_SERVICE_STARTED,
                    (self._svc_name_, ""),
                )
                self._coordinator = _build_default_coordinator()
                self._coordinator.run_forever()

    except ImportError:
        OGKWindowsService = None  # type: ignore[assignment]


if __name__ == "__main__":
    if "--enroll" in sys.argv:
        idx = sys.argv.index("--enroll")
        if idx + 1 >= len(sys.argv):
            print("Cách dùng: python -m src.service --enroll <MA_GHEP_DOI_8_KY_TU>")
            sys.exit(2)
        code = sys.argv[idx + 1].strip().upper()
        coord = _build_default_coordinator()
        assert coord.sync_client is not None
        fp = f"win-{platform.node()}-{platform.machine()}-{platform.version()}"[:128]
        res = coord.sync_client.enroll(code, fp)
        coord.sync_client.fetch_policy()
        coord._sync_dns_categories_from_policy()
        print(f"Ghép đôi thành công! device_id={res['device_id']} child_id={res.get('child_id')}")
    elif "--console" in sys.argv:
        coord = _build_default_coordinator()
        print("Đang chạy OGK-Agent ở chế độ console (Ctrl+C để dừng)...")
        try:
            coord.run_forever()
        except KeyboardInterrupt:
            coord.stop()
    elif sys.platform == "win32" and "OGKWindowsService" in globals() and OGKWindowsService:
        win32serviceutil.HandleCommandLine(OGKWindowsService)
