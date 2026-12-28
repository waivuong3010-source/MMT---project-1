"""Windows Service (LocalSystem), kênh IPC cục bộ và điều phối lõi OGK-Agent."""

from __future__ import annotations

import argparse
import asyncio
from collections import deque
from datetime import datetime, timezone
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import logging
import math
import os
from pathlib import Path
import platform
import secrets
import sys
import threading
import time
from typing import Any, Callable
from urllib.parse import parse_qs, urlsplit
import uuid

_AGENT_DIR = Path(__file__).resolve().parents[1]
if str(_AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(_AGENT_DIR))

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes  # noqa: E402

from src.app_controller import (  # noqa: E402
    AppController,
    ForegroundAppTracker,
    get_foreground_app_identity,
)
from src.dns_proxy import DNSProxyEngine, LocalDNSProxyServer  # noqa: E402
from src.http_proxy import HttpPathProxyEngine, LocalHttpProxyServer  # noqa: E402
from src.local_store import DEFAULT_DB_PATH, LocalStore  # noqa: E402
from src.network_guard import NetworkDnsGuard  # noqa: E402
from src.policy_enforcer import PolicyEnforcer  # noqa: E402
from src.screen_time import (  # noqa: E402
    ScreenTimeStatus,
    ScreenTimeTracker,
    is_windows_session_locked,
    lock_windows_workstation,
)
from src.sync_client import SyncClient  # noqa: E402

logger = logging.getLogger("ogk.service")

DEFAULT_IPC_PORT = 52111
TRAY_WATCHDOG_TIMEOUT_SEC = 45.0
DEFAULT_IPC_TOKEN_FILE = Path(r"C:\ProgramData\OGK-Agent-IPC\ipc_token.txt")
MAX_IPC_BODY_BYTES = 1_048_576


def _load_env_files(*, for_service: bool = False) -> None:
    """Nạp biến môi trường từ ProgramData/agent.env (và agent/.env CHỈ khi không chạy Service)."""
    candidates = [Path(r"C:\ProgramData\OGK-Agent\agent.env")]
    if not for_service:
        candidates.append(_AGENT_DIR / ".env")
    for env_file in candidates:
        try:
            if not env_file.is_file():
                continue
            for raw_line in env_file.read_text(encoding="utf-8").splitlines():
                line = raw_line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, val = line.split("=", 1)
                os.environ.setdefault(key.strip(), val.strip().strip('"').strip("'"))
        except OSError:
            continue


def _resolve_db_path(for_service: bool = False) -> Path:
    explicit = os.environ.get("OGK_DB_PATH")
    if explicit:
        return Path(explicit)
    try:
        DEFAULT_DB_PATH.parent.mkdir(parents=True, exist_ok=True)
        probe = DEFAULT_DB_PATH.parent / ".write_probe"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink(missing_ok=True)
        return DEFAULT_DB_PATH
    except OSError:
        if for_service:
            raise
        fallback = _AGENT_DIR / "data" / "agent.db"
        logger.warning(
            "Không có quyền ghi %s (chạy non-Admin). Dùng DB cục bộ tạm tại %s",
            DEFAULT_DB_PATH.parent,
            fallback,
        )
        return fallback


def _resolve_ipc_token_file(db_path: Path, for_service: bool = False) -> Path:
    explicit = os.environ.get("OGK_IPC_TOKEN_FILE", "").strip()
    if explicit:
        return Path(explicit)
    if for_service or db_path == DEFAULT_DB_PATH:
        return DEFAULT_IPC_TOKEN_FILE
    return _AGENT_DIR / "data" / "ipc_token.txt"


def _get_or_create_device_fingerprint(store: LocalStore) -> str:
    fp = store.get_state("device_fingerprint")
    if fp:
        return fp
    raw = f"{platform.node()}|{platform.machine()}|{uuid.getnode()}".encode("utf-8")
    fp = "fp-" + hashlib.sha256(raw).hexdigest()[:32]
    store.set_state("device_fingerprint", fp)
    return fp


def _compute_cert_sha256(cert_path: Path) -> str | None:
    try:
        cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
        return cert.fingerprint(hashes.SHA256()).hex()
    except Exception:
        return None


def _is_local_or_private_host(server_url: str) -> bool:
    host = (urlsplit(server_url).hostname or "").strip().lower()
    if not host:
        return False
    if host in ("localhost", "testserver") or host.endswith(".local"):
        return True
    try:
        ip_obj = ipaddress.ip_address(host)
        return bool(ip_obj.is_loopback or ip_obj.is_private)
    except ValueError:
        return False


def _resolve_tls_ca_and_pin(
    server_url: str,
    store: LocalStore,
    *,
    url_changed: bool = False,
) -> tuple[Path | None, str | None]:
    explicit_ca = os.environ.get("OGK_CA_CERT", "").strip()
    explicit_pin = os.environ.get("OGK_SERVER_SHA256", "").strip() or None
    if explicit_ca:
        ca_p = Path(explicit_ca)
        return (ca_p if ca_p.is_file() else None), explicit_pin

    if _is_local_or_private_host(server_url):
        ca_path = _AGENT_DIR / "certs" / "ca.crt"
        server_crt = _AGENT_DIR / "certs" / "server.crt"
        pin = explicit_pin
        if not pin and not url_changed:
            pin = store.get_state("pinned_server_sha256")
        if not pin and os.environ.get("OGK_AUTO_PIN_CERT", "1") != "0" and server_crt.is_file():
            pin = _compute_cert_sha256(server_crt)
        return (ca_path if ca_path.is_file() else None), pin

    # Kết nối qua tên miền HTTPS công khai (vd. Cloudflare Tunnel) -> dùng CA hệ điều hành
    return None, explicit_pin


class AgentIPCState:
    """Trạng thái chia sẻ qua IPC giữa Service (LocalSystem) và Tray UI (User)."""

    def __init__(self, ipc_token: str) -> None:
        self.ipc_token = ipc_token
        self._lock = threading.Lock()
        self.last_tray_heartbeat: float = time.monotonic()
        self.tray_seen: bool = False
        self.tray_icon_hidden: bool = False
        self.online: bool = False
        self.child_name: str = "Em"
        self.device_id: str = "unknown"
        self.policy_id: str = "none"
        self.external_idle_seconds: float | None = None
        self.external_idle_ts: float = 0.0
        self.external_fg_app: str | None = None
        self.external_fg_exe: str | None = None
        self.external_fg_ts: float = 0.0
        self.screen_status: dict[str, Any] = {
            "used_seconds": 0,
            "quota_seconds": 5400,
            "remaining_seconds": 5400,
            "should_lock": False,
            "lock_reason": "",
            "grace_remaining_seconds": 0,
            "clock_tampered": False,
            "parent_paused": False,
            "parent_pause_until": None,
            "reward_bonus_minutes": 0,
        }
        self.notifications: deque[dict[str, str]] = deque(maxlen=50)
        self.pending_block_events: deque[dict[str, Any]] = deque(maxlen=50)
        self.parent_responses: deque[dict[str, Any]] = deque(maxlen=50)
        self.app_group_usage: list[dict[str, Any]] = []

    def reset_activity_state(self) -> None:
        with self._lock:
            self.screen_status.update({
                "used_seconds": 0,
                "remaining_seconds": self.screen_status.get("quota_seconds", 5400),
                "should_lock": False,
                "lock_reason": "",
                "grace_remaining_seconds": 0,
                "parent_paused": False,
                "parent_pause_until": None,
                "reward_bonus_minutes": 0,
            })
            self.app_group_usage.clear()
            self.pending_block_events.clear()
            self.parent_responses.clear()

    def update_identity(self, *, child_name: str, device_id: str, policy_id: str) -> None:
        with self._lock:
            self.child_name = child_name
            self.device_id = device_id
            self.policy_id = policy_id

    def update_status(
        self,
        status: ScreenTimeStatus,
        app_group_usage: list[dict[str, Any]] | None = None,
    ) -> None:
        with self._lock:
            self.screen_status = {
                "used_seconds": status.used_seconds,
                "quota_seconds": status.quota_seconds,
                "remaining_seconds": status.remaining_seconds,
                "should_lock": status.should_lock,
                "lock_reason": status.lock_reason,
                "grace_remaining_seconds": status.grace_remaining_seconds,
                "clock_tampered": status.clock_tampered,
                "parent_paused": status.parent_paused,
                "parent_pause_until": status.parent_pause_until,
                "reward_bonus_minutes": status.reward_bonus_minutes,
            }
            if app_group_usage is not None:
                self.app_group_usage = list(app_group_usage)

    def push_notification(self, kind: str, title: str, message: str) -> None:
        with self._lock:
            self.notifications.append({"kind": kind, "title": title, "message": message})

    def push_block_event(self, block_type: str, subject: str, reason: str, policy_id: str) -> None:
        title = f"Đã chặn {subject}"
        with self._lock:
            self.notifications.append({"kind": block_type, "title": title, "message": reason})
            self.pending_block_events.append({
                "type": block_type,
                "subject": subject,
                "reason": reason,
                "policy_id": policy_id,
                "set_by": "Ba/Mẹ (Phụ huynh)",
            })

    def push_parent_responses(self, responses: list[dict[str, Any]]) -> None:
        if not responses:
            return
        with self._lock:
            for item in responses:
                self.parent_responses.append(item)

    def pop_notifications(self) -> list[dict[str, str]]:
        with self._lock:
            items = list(self.notifications)
            self.notifications.clear()
            return items

    def get_tray_status_payload(self, consume: bool = True) -> dict[str, Any]:
        """Trả về payload đầy đủ tương thích cả Tray UI (AgentStatus), Child App lẫn legacy IPC."""
        with self._lock:
            st = dict(self.screen_status)
            notifications = list(self.notifications)
            block_events = list(self.pending_block_events)
            responses = list(self.parent_responses)
            if consume:
                self.notifications.clear()
                self.pending_block_events.clear()
                self.parent_responses.clear()

            rem_sec = float(st["remaining_seconds"])
            rem_min = 0 if rem_sec <= 0 else int(math.ceil(rem_sec / 60.0))
            grace_sec = float(st["grace_remaining_seconds"])

            return {
                **st,
                "notifications": notifications,
                "child_name": self.child_name,
                "device_id": self.device_id,
                "policy_id": self.policy_id,
                "used_minutes": int(round(float(st["used_seconds"]) / 60.0)),
                "quota_minutes": int(round(float(st["quota_seconds"]) / 60.0)),
                "remaining_minutes": rem_min,
                "in_grace_period": grace_sec > 0,
                "grace_seconds_left": int(round(grace_sec)),
                "is_locked": bool(st["should_lock"]),
                "parent_paused": bool(st.get("parent_paused", False)),
                "parent_pause_until": st.get("parent_pause_until"),
                "reward_bonus_minutes": int(st.get("reward_bonus_minutes", 0)),
                "online": self.online,
                "app_group_usage": list(self.app_group_usage),
                "pending_block_events": block_events,
                "parent_responses": responses,
            }

    def record_tray_heartbeat(
        self,
        idle_seconds: float | None = None,
        foreground_app: str | None = None,
        foreground_exe: str | None = None,
    ) -> None:
        now = time.monotonic()
        with self._lock:
            self.tray_seen = True
            self.tray_icon_hidden = False
            self.last_tray_heartbeat = now
            if idle_seconds is not None:
                self.external_idle_seconds = max(0.0, float(idle_seconds))
                self.external_idle_ts = now
            if foreground_app:
                self.external_fg_app = foreground_app.strip().lower()[:128]
                self.external_fg_exe = foreground_exe.strip()[:512] if foreground_exe else None
                self.external_fg_ts = now

    def get_recent_external_foreground(self, max_age_sec: float = 30.0) -> tuple[str | None, str | None]:
        with self._lock:
            if self.external_fg_app and (time.monotonic() - self.external_fg_ts) <= max_age_sec:
                return self.external_fg_app, self.external_fg_exe
            return None, None

    def get_recent_external_idle(self, max_age_sec: float = 30.0) -> float | None:
        with self._lock:
            if self.external_idle_seconds is None:
                return None
            if (time.monotonic() - self.external_idle_ts) <= max_age_sec:
                return self.external_idle_seconds
            return None

    def is_tray_alive(self, timeout_sec: float = TRAY_WATCHDOG_TIMEOUT_SEC) -> bool:
        """Kiểm tra Tray UI có đang chạy & hiển thị icon hay không (chống lạm dụng F5)."""
        with self._lock:
            if self.tray_icon_hidden:
                return False
            return (time.monotonic() - self.last_tray_heartbeat) <= timeout_sec


def start_ipc_server(
    ipc_state: AgentIPCState,
    host: str = "127.0.0.1",
    port: int = DEFAULT_IPC_PORT,
    on_tray_hidden: Callable[[], None] | None = None,
    on_child_request: Callable[[str, dict[str, Any]], dict[str, Any]] | None = None,
    get_transparency: Callable[[], dict[str, Any]] | None = None,
    on_uninstall: Callable[[str, str, str], tuple[int, dict[str, Any]]] | None = None,
    get_rewards: Callable[[], dict[str, Any]] | None = None,
    on_reward_submit: Callable[[str, str], tuple[int, dict[str, Any]]] | None = None,
    on_enroll: Callable[[dict[str, Any]], tuple[int, dict[str, Any]]] | None = None,
) -> ThreadingHTTPServer:
    """Khởi chạy HTTP IPC cục bộ bảo vệ bằng X-OGK-Token / X-OGK-Local-Token."""

    class IPCHandler(BaseHTTPRequestHandler):
        timeout = 5.0

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _authorized(self) -> bool:
            token = (
                self.headers.get("X-OGK-Token")
                or self.headers.get("X-OGK-Local-Token")
                or ""
            )
            return secrets.compare_digest(token.encode("utf-8"), ipc_state.ipc_token.encode("utf-8"))

        def _send_json(self, code: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            try:
                self.send_response(code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionAbortedError, ConnectionResetError):
                # Client IPC (Tray UI / Child App) có thể tự đóng socket khi hết timeout
                return

        def _read_json(self) -> dict[str, Any] | None:
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                return None
            if length < 0 or length > MAX_IPC_BODY_BYTES:
                return None
            raw = self.rfile.read(length) if length > 0 else b"{}"
            try:
                parsed = json.loads(raw.decode("utf-8"))
                return parsed if isinstance(parsed, dict) else {}
            except ValueError:
                return None

        def do_GET(self) -> None:  # noqa: N802
            if not self._authorized():
                self._send_json(401, {"error": "unauthorized"})
                return
            parsed_url = urlsplit(self.path)
            path = parsed_url.path
            if path == "/ipc/status":
                qs = parse_qs(parsed_url.query)
                peek = qs.get("peek", ["0"])[0] in ("1", "true", "yes")
                self._send_json(200, ipc_state.get_tray_status_payload(consume=not peek))
                return
            if path == "/ipc/transparency":
                if get_transparency is not None:
                    self._send_json(200, get_transparency())
                else:
                    self._send_json(200, {"ok": True, "audit_logs": [], "top_apps": [], "top_domains": []})
                return
            if path == "/ipc/rewards":
                if get_rewards is not None:
                    self._send_json(200, get_rewards())
                else:
                    self._send_json(200, {"ok": True, "tasks": []})
                return
            self._send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:  # noqa: N802
            if not self._authorized():
                self._send_json(401, {"error": "unauthorized"})
                return
            data = self._read_json()
            if data is None:
                self._send_json(400, {"ok": False, "error": "invalid_payload"})
                return
            path = self.path.split("?", 1)[0]

            if path == "/ipc/tray-heartbeat":
                if data.get("icon_visible") is False:
                    with ipc_state._lock:
                        ipc_state.tray_seen = True
                        ipc_state.tray_icon_hidden = True
                    if on_tray_hidden is not None:
                        on_tray_hidden()
                    self._send_json(200, {"ok": True, "service_action": "STOP_SERVICE_ANTI_ABUSE"})
                    return
                raw_idle = data.get("idle_seconds")
                idle_val: float | None = None
                if isinstance(raw_idle, (int, float)) and not isinstance(raw_idle, bool):
                    cand = float(raw_idle)
                    if math.isfinite(cand) and 0.0 <= cand <= 86400.0:
                        idle_val = cand
                raw_fg_app = data.get("foreground_app")
                raw_fg_exe = data.get("foreground_exe")
                fg_app = raw_fg_app.strip() if isinstance(raw_fg_app, str) and raw_fg_app.strip() else None
                fg_exe = raw_fg_exe.strip() if isinstance(raw_fg_exe, str) and raw_fg_exe.strip() else None
                ipc_state.record_tray_heartbeat(
                    idle_seconds=idle_val,
                    foreground_app=fg_app,
                    foreground_exe=fg_exe,
                )
                self._send_json(200, {"ok": True, "service_action": "CONTINUE"})
                return

            if path == "/ipc/requests/extra-time":
                if on_child_request is not None:
                    res = on_child_request("extra_time", data)
                    code = 400 if res.get("ok") is False and res.get("validation_error") else (200 if not res.get("queued") else 202)
                    self._send_json(code, res)
                    return
                self._send_json(503, {"ok": False, "error": "handler_unavailable"})
                return

            if path == "/ipc/requests/false-positive":
                if on_child_request is not None:
                    res = on_child_request("false_positive", data)
                    code = 400 if res.get("ok") is False and res.get("validation_error") else (200 if not res.get("queued") else 202)
                    self._send_json(code, res)
                    return
                self._send_json(503, {"ok": False, "error": "handler_unavailable"})
                return

            if path == "/ipc/uninstall":
                if on_uninstall is not None:
                    code, payload = on_uninstall(
                        str(data.get("parent_password", "")),
                        str(data.get("reason", "")),
                        str(data.get("totp_code", "")),
                    )
                    self._send_json(code, payload)
                    return
                self._send_json(503, {"ok": False, "error": "Chưa kết nối OGK-Server."})
                return

            if path == "/ipc/rewards/submit":
                if on_reward_submit is not None:
                    code, payload = on_reward_submit(
                        str(data.get("task_id", "")),
                        str(data.get("note", "")),
                    )
                    self._send_json(code, payload)
                    return
                self._send_json(503, {"ok": False, "error": "Chưa kết nối OGK-Server."})
                return

            if path == "/ipc/enroll":
                if on_enroll is not None:
                    code, payload = on_enroll(data)
                    self._send_json(code, payload)
                    return
                self._send_json(503, {"ok": False, "error": "Chưa cấu hình trình ghép đôi."})
                return

            self._send_json(404, {"error": "not_found"})

    class _DaemonThreadingHTTPServer(ThreadingHTTPServer):
        daemon_threads = True
        allow_reuse_address = True

    server = _DaemonThreadingHTTPServer((host, port), IPCHandler)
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
        enable_ws: bool = True,
        enable_os_lock: bool = False,
        strict_dns: bool = False,
        enable_network_dns_guard: bool = False,
        enable_http_proxy: bool = False,
        http_proxy_port: int = 8888,
        enable_https_inspection: bool = False,
        ca_cert_path: str | Path | None = None,
        ca_key_path: str | Path | None = None,
        eye_break_interval_sec: float = 1200.0,
        ipc_token: str | None = None,
        ipc_token_file: str | Path | None = None,
        foreground_identity_fn: Callable[[], tuple[str | None, str | None]] = get_foreground_app_identity,
        network_guard: NetworkDnsGuard | None = None,
    ) -> None:
        self.store = store
        self.enforcer = enforcer
        self.sync_client = sync_client
        self.tray_timeout_sec = tray_timeout_sec
        self._enable_ws = enable_ws
        self._enable_os_lock = enable_os_lock
        self._strict_dns = strict_dns
        self.stop_event = threading.Event()

        resolved_token = ipc_token or os.environ.get("OGK_IPC_TOKEN") or store.get_state("ipc_token")
        if not resolved_token:
            resolved_token = secrets.token_hex(24)
        store.set_state("ipc_token", resolved_token)

        if ipc_token_file is not None:
            token_path = Path(ipc_token_file)
            try:
                token_path.parent.mkdir(parents=True, exist_ok=True)
                token_path.write_text(resolved_token, encoding="utf-8")
            except OSError as exc:
                logger.warning("Không thể ghi IPC token ra %s: %s", token_path, exc)

        self.ipc_state = AgentIPCState(resolved_token)
        self._ipc_server: ThreadingHTTPServer | None = None
        self._ipc_port = ipc_port
        self._ws_thread: threading.Thread | None = None
        self._ws_stop_event: threading.Event | None = None

        self._state_lock = threading.RLock()
        self._sync_lock = threading.RLock()
        self._rewards_cache_ts: float = 0.0
        self._rewards_cache_payload: dict[str, Any] | None = None
        self._stopped = False
        self._last_os_lock_attempt: float = 0.0
        self.tracker = ScreenTimeTracker(store, enforcer, eye_break_interval_sec=eye_break_interval_sec)
        self.app_controller = AppController(
            store,
            enforcer,
            on_block=self._on_app_blocked,
            now_utc_fn=self.tracker.effective_utc_dt,
        )
        self._foreground_identity_fn = foreground_identity_fn
        self.foreground_tracker = ForegroundAppTracker(
            store,
            enforcer,
            foreground_fn=self._effective_foreground_name,
            now_utc_fn=self.tracker.effective_utc_dt,
        )
        self.dns_engine = DNSProxyEngine(
            store,
            enforcer,
            on_block=self._on_domain_blocked,
            log_allowed_queries=True,
            now_utc_fn=self.tracker.effective_utc_dt,
        )
        self.dns_server = (
            LocalDNSProxyServer(self.dns_engine, host="127.0.0.1", port=dns_port)
            if enable_dns
            else None
        )
        self.http_proxy_engine = HttpPathProxyEngine(
            store,
            enforcer,
            on_block=self._on_domain_blocked,
            now_utc_fn=self.tracker.effective_utc_dt,
        )
        upstream_ca = os.environ.get("OGK_HTTP_PROXY_UPSTREAM_CA", "").strip() or None
        self.http_proxy_server = (
            LocalHttpProxyServer(
                self.http_proxy_engine,
                enforcer,
                host="127.0.0.1",
                port=http_proxy_port,
                enable_https_inspection=enable_https_inspection,
                ca_cert_path=ca_cert_path,
                ca_key_path=ca_key_path,
                upstream_ca_path=upstream_ca,  # Dùng OS trust store mặc định cho website HTTPS thật
                now_utc_fn=self.tracker.effective_utc_dt,
                blocked_local_ports=frozenset({ipc_port, http_proxy_port}),
            )
            if enable_http_proxy
            else None
        )
        self._enable_network_dns_guard = enable_network_dns_guard
        self.network_guard = network_guard or NetworkDnsGuard(
            store,
            enabled=enable_network_dns_guard and enforcer.should_lock_manual_dns(),
            on_tamper=self._on_dns_tamper,
        )
        self._last_network_guard_check: float = 0.0

        self._was_locked: bool = False
        self._clock_warned: bool = False
        self._last_policy_version: int = store.get_policy_version()
        self._refresh_identity_and_dns()
        self.ipc_state.update_status(
            self.tracker.snapshot_status(),
            app_group_usage=self.tracker.get_group_statuses(),
        )

    def _effective_foreground_identity(self) -> tuple[str | None, str | None]:
        """Ưu tiên cửa sổ foreground trực tiếp; nếu chạy Session 0 trả None thì dùng báo cáo từ Tray UI (Session 1+)."""
        fg_name, fg_exe = self._foreground_identity_fn()
        if fg_name:
            return fg_name, fg_exe
        return self.ipc_state.get_recent_external_foreground()

    def _effective_foreground_name(self) -> str | None:
        return self._effective_foreground_identity()[0]

    def _on_dns_tamper(self, iface: str, detected_servers: list[str]) -> None:
        detected = ", ".join(detected_servers) if detected_servers else "DHCP"
        msg = f"Phát hiện đổi DNS thủ công trên '{iface}' ({detected}) -> đã tự động khôi phục về 127.0.0.1."
        self.store.add_audit_log("Hệ thống (F2)", msg)
        self.ipc_state.push_notification("dns_tamper", "Khóa cấu hình DNS (F2)", msg)

    def _current_policy_id(self) -> str:
        pol = self.enforcer.current_policy or {}
        return str(pol.get("policy_id") or self.store.get_state("policy_id") or "unknown")

    def _on_app_blocked(self, name: str, reason: str) -> None:
        self.ipc_state.push_block_event("blocked_app", name, reason, self._current_policy_id())

    def _on_domain_blocked(self, domain: str, reason: str) -> None:
        self.ipc_state.push_block_event("blocked_domain", domain, reason, self._current_policy_id())

    def _refresh_identity_and_dns(self) -> None:
        pol = self.enforcer.current_policy or {}
        if pol:
            cat_domains = set(pol.get("category_blocked_domains", []))
            self.dns_engine.set_category_domains(cat_domains)
        self.ipc_state.update_identity(
            child_name=self.store.get_state("child_name", "Em") or "Em",
            device_id=self.store.get_state("device_id", "unknown") or "unknown",
            policy_id=self._current_policy_id(),
        )

    def _enqueue_agent_event(self, event_type: str, subject: str, duration_sec: int = 0) -> None:
        pol = self.enforcer.current_policy or {}
        device_id = self.store.get_state("device_id", "unknown") or "unknown"
        child_id = self.store.get_state("child_id", pol.get("child_id", "unknown")) or "unknown"
        self.store.enqueue_event({
            "ts": self.tracker.effective_utc_dt().astimezone(timezone.utc).isoformat(),
            "device_id": device_id,
            "child_id": child_id,
            "type": event_type,
            "subject": subject[:64],
            "duration_sec": int(duration_sec),
            "policy_id": self._current_policy_id(),
        })

    def _submit_child_request(self, kind: str, data: dict[str, Any]) -> dict[str, Any]:
        reason = str(data.get("reason", "")).strip()
        minutes: int | None = None
        if kind == "extra_time" and "requested_minutes" in data:
            raw_m = data["requested_minutes"]
            if isinstance(raw_m, bool):
                return {"ok": False, "validation_error": True, "error": "requested_minutes không hợp lệ."}
            try:
                minutes = int(raw_m)
            except (TypeError, ValueError):
                return {"ok": False, "validation_error": True, "error": "requested_minutes phải là số nguyên."}
            if not 5 <= minutes <= 240:
                return {"ok": False, "validation_error": True, "error": "requested_minutes phải từ 5 đến 240 phút."}
        subject = str(data.get("subject", "")).strip().lower() or None
        local_id = self.store.queue_child_request(
            kind=kind,
            reason=reason,
            requested_minutes=minutes,
            subject=subject,
            synced=False,
        )
        if self.sync_client and self.store.get_state("access_token"):
            try:
                srv = self.sync_client.submit_device_request(
                    kind=kind,
                    reason=reason,
                    requested_minutes=minutes,
                    subject=subject,
                )
                self.store.mark_child_request_synced(local_id, str(srv["id"]))
                return {"ok": True, "request": srv}
            except Exception as exc:
                resp = getattr(exc, "response", None)
                if resp is not None and 400 <= getattr(resp, "status_code", 0) < 500:
                    self.store.mark_child_request_synced(local_id, f"rejected-{local_id}")
                    try:
                        detail = resp.json().get("detail", str(exc))
                    except Exception:
                        detail = str(exc)
                    return {"ok": False, "error": str(detail)}
                logger.warning("Không gửi ngay được yêu cầu %s lên Server (sẽ đồng bộ lại): %s", kind, exc)

        return {"ok": True, "queued": True, "request": {"id": local_id, "kind": kind, "status": "pending"}}

    def _get_transparency_payload(self) -> dict[str, Any]:
        start_local = self.tracker.effective_utc_dt().astimezone().replace(hour=0, minute=0, second=0, microsecond=0)
        summary = self.store.get_today_transparency_summary(start_local.astimezone(timezone.utc))
        with self.ipc_state._lock:
            st = dict(self.ipc_state.screen_status)
            child_name = self.ipc_state.child_name
            group_usage = list(self.ipc_state.app_group_usage)
        used_min = int(round(float(st.get("used_seconds", 0)) / 60.0))
        quota_min = int(round(float(st.get("quota_seconds", 0)) / 60.0))
        rem_sec = float(st.get("remaining_seconds", 0))
        rem_min = 0 if rem_sec <= 0 else int(math.ceil(rem_sec / 60.0))
        return {
            "ok": True,
            "child_name": child_name,
            "used_minutes": used_min,
            "quota_minutes": quota_min,
            "remaining_minutes": rem_min,
            "app_group_usage": group_usage,
            **summary,
        }

    def _handle_lawful_uninstall(
        self, parent_password: str, reason: str, totp_code: str = ""
    ) -> tuple[int, dict[str, Any]]:
        if not self.sync_client or not self.store.get_state("access_token"):
            return 503, {"ok": False, "error": "Thiết bị chưa ghép đôi hoặc chưa kết nối OGK-Server."}
        try:
            res = self.sync_client.request_lawful_uninstall(parent_password, reason, totp_code=totp_code)
            if res.get("ok"):
                self.store.add_audit_log("Phụ huynh", "Xác thực gỡ cài đặt hợp pháp thành công")
                return 200, res
            return int(res.get("status_code", 403)), res
        except Exception as exc:
            return 503, {"ok": False, "error": f"Lỗi kết nối OGK-Server: {exc}"}

    def _invalidate_rewards_cache(self) -> None:
        with self._state_lock:
            self._rewards_cache_ts = 0.0
            self._rewards_cache_payload = None

    def _get_rewards_payload(self) -> dict[str, Any]:
        with self._state_lock:
            client = self.sync_client
            if not client or not self.store.get_state("access_token"):
                return {"ok": True, "tasks": []}
            now = time.monotonic()
            if self._rewards_cache_payload is not None and (now - self._rewards_cache_ts) < 30.0:
                return dict(self._rewards_cache_payload)
        try:
            payload = {"ok": True, "tasks": client.list_device_rewards()}
            with self._state_lock:
                self._rewards_cache_payload = payload
                self._rewards_cache_ts = time.monotonic()
            return dict(payload)
        except Exception as exc:
            return {"ok": False, "error": f"Lỗi kết nối OGK-Server: {exc}", "tasks": []}

    def _handle_reward_submit(self, task_id: str, note: str) -> tuple[int, dict[str, Any]]:
        with self._state_lock:
            client = self.sync_client
        if not client or not self.store.get_state("access_token"):
            return 503, {"ok": False, "error": "Thiết bị chưa ghép đôi hoặc chưa kết nối OGK-Server."}
        if not task_id.strip():
            return 400, {"ok": False, "error": "Thiếu task_id."}
        try:
            task = client.submit_device_reward(task_id.strip(), note)
            self._invalidate_rewards_cache()
            return 200, {"ok": True, "task": task}
        except Exception as exc:
            resp = getattr(exc, "response", None)
            if resp is not None and 400 <= getattr(resp, "status_code", 0) < 500:
                try:
                    detail = resp.json().get("detail", str(exc))
                except Exception:
                    detail = str(exc)
                return resp.status_code, {"ok": False, "error": str(detail)}
            return 503, {"ok": False, "error": f"Lỗi kết nối OGK-Server: {exc}"}

    def _stop_ws_thread(self) -> None:
        ws_stop = self._ws_stop_event
        ws_thread = self._ws_thread
        if ws_stop is not None:
            ws_stop.set()
        if ws_thread is not None and ws_thread.is_alive():
            ws_thread.join(timeout=3.0)
        self._ws_thread = None
        self._ws_stop_event = None

    def _start_ws_thread_if_ready(self, *, restart: bool = False) -> None:
        if restart:
            self._stop_ws_thread()
        client = self.sync_client
        if (
            self._enable_ws
            and client is not None
            and self.store.get_state("access_token")
            and not self.stop_event.is_set()
            and (self._ws_thread is None or not self._ws_thread.is_alive())
        ):
            ws_stop = threading.Event()
            self._ws_stop_event = ws_stop
            self._ws_thread = threading.Thread(
                target=self._run_ws_loop,
                args=(client, ws_stop),
                daemon=True,
            )
            self._ws_thread.start()

    def _handle_ipc_enroll(self, data: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        code = str(data.get("code", "")).strip().upper()
        if len(code) != 8 or not code.isalnum():
            return 400, {"ok": False, "error": "Mã ghép đôi phải gồm đúng 8 ký tự chữ hoặc số."}

        current_url = (
            (self.sync_client._base_url if self.sync_client is not None else "")
            or (self.store.get_state("server_url") or "")
            or os.environ.get("OGK_SERVER_URL", "")
        ).strip().rstrip("/")
        raw_req_url = str(data.get("server_url", "")).strip().rstrip("/")
        resolved_url = raw_req_url or current_url or "https://localhost:8443"

        sp = urlsplit(resolved_url)
        host = (sp.hostname or "").strip().lower()
        is_dev_loopback_http = sp.scheme == "http" and host in ("127.0.0.1", "localhost", "testserver")
        if not host or (sp.scheme != "https" and not is_dev_loopback_http):
            return 400, {"ok": False, "error": "Địa chỉ OGK-Server phải dùng HTTPS (vd: https://localhost:8443)."}

        already_enrolled = bool(self.store.get_state("access_token"))
        url_changed = bool(current_url and resolved_url.lower() != current_url.lower())

        # Chống giả mạo máy chủ (STRIDE Spoofing): nếu thiết bị ĐÃ ghép đôi, không cho phép
        # tiến trình User Session tự ý đổi server_url sang máy chủ khác nếu không xác thực mật khẩu Phụ huynh.
        if already_enrolled and url_changed:
            parent_pw = str(data.get("parent_password", ""))
            totp_code = str(data.get("totp_code", "")).strip()
            if not parent_pw:
                return 403, {
                    "ok": False,
                    "error": (
                        "Thiết bị đã ghép đôi. Để đổi sang địa chỉ OGK-Server khác, "
                        "vui lòng nhập Mật khẩu Phụ huynh (và mã 2FA nếu có)."
                    ),
                }
            if self.sync_client is None:
                return 503, {"ok": False, "error": "Chưa có kết nối máy chủ hiện tại để xác minh mật khẩu."}
            auth_status, auth_payload = self._handle_lawful_uninstall(
                parent_pw, "Xác thực phụ huynh để đổi địa chỉ OGK-Server khi ghép đôi lại", totp_code
            )
            if auth_status != 200 or not auth_payload.get("ok"):
                return auth_status, {
                    "ok": False,
                    "error": str(auth_payload.get("error", "Không xác thực được mật khẩu Phụ huynh.")),
                }

        target_sync = self.sync_client
        created_new_client = False
        ca_path, pinned = _resolve_tls_ca_and_pin(resolved_url, self.store, url_changed=url_changed)
        if target_sync is None or url_changed:
            target_sync = SyncClient(
                resolved_url,
                self.store,
                self.enforcer,
                ca_cert_path=ca_path,
                pinned_server_sha256=pinned,
            )
            created_new_client = True

        try:
            fp = _get_or_create_device_fingerprint(self.store)
            device_name = str(data.get("device_name", "")).strip() or platform.node() or "Windows-PC"
            res = target_sync.enroll(code, fp, device_name=device_name)
        except Exception as exc:
            if created_new_client and target_sync is not None:
                target_sync.close()
            resp = getattr(exc, "response", None)
            if resp is not None and 400 <= getattr(resp, "status_code", 0) < 500:
                try:
                    detail = resp.json().get("detail", str(exc))
                except Exception:
                    detail = str(exc)
                return int(resp.status_code), {"ok": False, "error": str(detail)}
            return 400, {"ok": False, "error": str(exc)}

        with self._state_lock:
            old_client = self.sync_client if created_new_client else None
            self.sync_client = target_sync
            self.store.set_state("server_url", resolved_url)
            if pinned:
                self.store.set_state("pinned_server_sha256", pinned)
            elif url_changed and not _is_local_or_private_host(resolved_url):
                self.store.delete_state("pinned_server_sha256")
            self.tracker.reset_for_wipe()
            self.foreground_tracker.reset()
            self.app_controller.clear_cache()
            self.ipc_state.reset_activity_state()
            self.ipc_state.online = True
            self._rewards_cache_ts = 0.0
            self._rewards_cache_payload = None
            self._last_policy_version = self.store.get_policy_version()
            self._was_locked = False
            self._refresh_identity_and_dns()

        # Dừng luồng WS cũ (đang nối server/token cũ) trước khi đóng old_client và khởi chạy WS mới
        need_ws_restart = created_new_client or already_enrolled
        if need_ws_restart:
            self._stop_ws_thread()

        if old_client is not None:
            with self._sync_lock:
                try:
                    old_client.close()
                except Exception:
                    pass

        self._start_ws_thread_if_ready(restart=False)
        return 200, {
            "ok": True,
            "device_id": res.get("device_id", ""),
            "child_id": res.get("child_id", ""),
            "child_name": res.get("child_name") or self.store.get_state("child_name") or "Em",
        }

    def handle_remote_command(self, cmd: dict[str, Any]) -> None:
        """Xử lý lệnh khẩn nhận qua WebSocket hoặc Heartbeat (thread-safe)."""
        action = str(cmd.get("action", "")).upper()
        sync_target: SyncClient | None = None
        with self._state_lock:
            if action == "LOCK_NOW":
                self.tracker.set_force_locked(True)
                self.store.add_audit_log("Ba/Mẹ (lệnh khẩn)", "Đã gửi lệnh khóa thiết bị ngay (LOCK_NOW)")
            elif action == "UNLOCK_NOW":
                self.tracker.set_force_locked(False)
                self.store.add_audit_log("Ba/Mẹ (lệnh khẩn)", "Đã mở khóa thiết bị (UNLOCK_NOW)")
            elif action == "ADD_15_MIN":
                self.tracker.add_bonus_minutes(15)
                self.store.add_audit_log("Ba/Mẹ (lệnh khẩn)", "Đã cộng thêm 15 phút sử dụng (ADD_15_MIN)")
                self.ipc_state.push_notification(
                    "override_granted",
                    "Ba/Mẹ đã cộng thêm 15 phút",
                    "Em được cộng thêm 15 phút sử dụng máy tính.",
                )
            elif action == "SYNC_POLICY":
                self._rewards_cache_ts = 0.0
                self._rewards_cache_payload = None
                if self.sync_client and self.store.get_state("access_token"):
                    sync_target = self.sync_client
            elif action == "WIPE_LOCAL_DATA":
                # Xóa sạch dữ liệu hoạt động/cache của trẻ NHƯNG GIỮ NGUYÊN ghép đôi & DNS backup
                self._rewards_cache_ts = 0.0
                self._rewards_cache_payload = None
                self.store.wipe_child_data()
                self.enforcer.clear_policy()
                self.dns_engine.set_category_domains(set())
                self.tracker.reset_for_wipe()
                self.foreground_tracker.reset()
                self.app_controller.clear_cache()
                self._last_policy_version = 0
                self._was_locked = False
                self._clock_warned = False
                self.ipc_state.reset_activity_state()
                self.ipc_state.update_identity(
                    child_name=self.store.get_state("child_name", "Em") or "Em",
                    device_id=self.store.get_state("device_id", "unknown") or "unknown",
                    policy_id="none",
                )
                self.ipc_state.push_notification(
                    "info",
                    "Đã xóa dữ liệu cục bộ",
                    "Dữ liệu hoạt động trên thiết bị này đã được xóa theo yêu cầu của Ba/Mẹ (thiết bị vẫn giữ ghép đôi).",
                )

        # Gọi mạng fetch_policy() ngoài _state_lock (dùng _sync_lock) để không chặn step_once()/IPC
        if sync_target is not None:
            with self._sync_lock:
                try:
                    if sync_target.fetch_policy():
                        with self._state_lock:
                            new_ver = self.store.get_policy_version()
                            if new_ver != self._last_policy_version:
                                self.store.add_audit_log(
                                    "Ba/Mẹ (chính sách)",
                                    f"Đồng bộ quy định v{self._last_policy_version} -> v{new_ver}",
                                )
                                self._last_policy_version = new_ver
                                self._refresh_identity_and_dns()
                except Exception as exc:
                    logger.debug("SYNC_POLICY lỗi: %s", exc)

    def sync_once(self) -> None:
        """Thực hiện một chu kỳ đồng bộ với OGK-Server (heartbeat, policy, events, requests)."""
        with self._sync_lock:
            client = self.sync_client
            if not client or not self.store.get_state("access_token"):
                return
            try:
                with self.ipc_state._lock:
                    used_sec = int(self.ipc_state.screen_status["used_seconds"])
                    is_locked = bool(self.ipc_state.screen_status["should_lock"])

                hb = client.heartbeat(
                    used_sec,
                    is_locked,
                    usage_day=self.tracker.current_date,
                    app_group_usage=self.tracker.get_group_usage_seconds(),
                )
                self.ipc_state.online = True

                if "server_utc_ts" in hb:
                    tampered = self.tracker.sync_server_time(float(hb["server_utc_ts"]))
                    if (tampered or hb.get("clock_skew_warning")) and not self._clock_warned:
                        self._clock_warned = True
                        self.store.add_audit_log("Hệ thống (M6)", "Phát hiện đồng hồ hệ thống lệch > 2 phút")
                        self.ipc_state.push_notification(
                            "clock_tampered",
                            "Cảnh báo đồng bộ thời gian",
                            "Đồng hồ Windows lệch so với máy chủ; bộ đếm vẫn dùng thời gian chuẩn.",
                        )
                    elif not tampered and not hb.get("clock_skew_warning"):
                        self._clock_warned = False

                new_ver = self.store.get_policy_version()
                if new_ver != self._last_policy_version:
                    self.store.add_audit_log(
                        "Ba/Mẹ (chính sách)",
                        f"Cập nhật quy định từ phiên bản v{self._last_policy_version} lên v{new_ver}",
                    )
                    self._last_policy_version = new_ver
                    self._refresh_identity_and_dns()

                for cmd in hb.get("pending_commands", []):
                    self.handle_remote_command(cmd)

                client.flush_events(batch_size=500)

                for req in self.store.get_unsynced_child_requests():
                    try:
                        srv = client.submit_device_request(
                            kind=req["kind"],
                            reason=req["reason"],
                            requested_minutes=req["requested_minutes"],
                            subject=req["subject"],
                        )
                        self.store.mark_child_request_synced(req["local_id"], str(srv["id"]))
                    except Exception as exc:
                        resp = getattr(exc, "response", None)
                        if resp is not None and 400 <= getattr(resp, "status_code", 0) < 500:
                            self.store.mark_child_request_synced(req["local_id"], f"rejected-{req['local_id']}")
                        else:
                            raise

                srv_requests = client.list_device_requests()
                new_responses = self.store.sync_server_requests_and_pop_responses(srv_requests)
                self.ipc_state.push_parent_responses(new_responses)
            except Exception as exc:
                self.ipc_state.online = False
                logger.debug("Đồng bộ OGK-Server tạm gián đoạn: %s", exc)

    def step_once(self) -> bool:
        """Chạy 1 chu kỳ kiểm tra. Trả về False nếu Tray UI mất tín hiệu (F5)."""
        with self._state_lock:
            offline_reason = ""
            if self.sync_client and self.store.get_state("last_sync_utc"):
                expired, fallback = self.sync_client.is_offline_grace_expired(
                    now_utc_ts=self.tracker.effective_utc_ts()
                )
                if expired and fallback == "fail-closed":
                    offline_reason = "Đã quá hạn ngoại tuyến cho phép; cần kết nối lại OGK-Server."

            if self._enable_network_dns_guard and self.dns_server is not None:
                self.network_guard.set_enabled(self.enforcer.should_lock_manual_dns())

            fg_name, fg_exe = self._effective_foreground_identity()
            active_group_id: str | None = None
            if fg_name:
                fg_sha = self.app_controller.get_cached_sha256(fg_exe)
                matched_grp = self.enforcer.match_app_group(fg_name, fg_sha)
                if matched_grp:
                    active_group_id = str(matched_grp["group_id"])

            session_locked = is_windows_session_locked()
            ext_idle = self.ipc_state.get_recent_external_idle()
            status, warnings = self.tracker.tick(
                is_session_locked=session_locked,
                external_idle_seconds=ext_idle,
                offline_force_lock_reason=offline_reason,
                active_app_group=active_group_id,
            )
            self.ipc_state.update_status(status, app_group_usage=self.tracker.get_group_statuses())

            for w in warnings:
                self.ipc_state.push_notification(
                    "quota_warning",
                    f"Còn {w} phút sử dụng",
                    f"Máy sẽ tự khóa sau {w} phút nữa (có 60 giây ân hạn để lưu bài).",
                )
            for gw in self.tracker.pop_group_warnings():
                self.ipc_state.push_notification(
                    "quota_warning",
                    f"Nhóm {gw['label']} còn {gw['threshold_min']} phút",
                    f"Ngân sách cho nhóm '{gw['label']}' còn {gw['threshold_min']} phút hôm nay.",
                )

            if not status.should_lock and not status.parent_paused and self.tracker.pop_eye_break_reminder():
                self.ipc_state.push_notification(
                    "eye_break",
                    "Đến giờ nghỉ mắt 20-20-20 rồi!",
                    "Em đã nhìn màn hình liên tục 20 phút. Hãy nhìn ra xa khoảng 6 mét trong 20 giây nhé!",
                )

            now_mono = time.monotonic()
            if status.should_lock and not self._was_locked:
                self._enqueue_agent_event("locked", status.lock_reason or "locked")
                self.ipc_state.push_notification("locked", "Tạm khóa máy tính", status.lock_reason)
                if self._enable_os_lock and not session_locked:
                    if not lock_windows_workstation():
                        logger.warning("Không thể khóa màn hình Windows (lock_windows_workstation trả về False).")
                    self._last_os_lock_attempt = now_mono
                elif not self._enable_os_lock:
                    logger.info(
                        "Đã kích hoạt trạng thái khóa (%s) nhưng OGK_ENABLE_OS_LOCK đang tắt (chỉ khóa logic).",
                        status.lock_reason or "locked",
                    )
            elif status.should_lock and self._enable_os_lock and not session_locked:
                # Nếu trẻ đăng nhập lại khi máy vẫn đang trong trạng thái bị khóa -> tự khóa lại sau 5s
                if (now_mono - self._last_os_lock_attempt) >= 5.0:
                    if not lock_windows_workstation():
                        logger.warning("Không thể khóa lại màn hình Windows (lock_windows_workstation trả về False).")
                    self._last_os_lock_attempt = now_mono
            self._was_locked = status.should_lock

            if not status.parent_paused:
                self.app_controller.scan_and_enforce(exhausted_groups=self.tracker.exhausted_app_groups())
            self.foreground_tracker.tick(is_paused=session_locked or status.should_lock or status.parent_paused)

            if (now_mono - self._last_network_guard_check) >= 5.0:
                self._last_network_guard_check = now_mono
                self.network_guard.tick()

            if self.ipc_state.tray_seen and not self.ipc_state.is_tray_alive(self.tray_timeout_sec):
                self.stop_event.set()
                return False

            return True

    def _run_ws_loop(self, client: SyncClient, ws_stop: threading.Event) -> None:
        asyncio.run(
            client.listen_commands_ws(
                on_command=self.handle_remote_command,
                stop_event=ws_stop,
            )
        )

    def start(self) -> None:
        self._refresh_identity_and_dns()
        self._ipc_server = start_ipc_server(
            self.ipc_state,
            port=self._ipc_port,
            on_tray_hidden=self.stop_event.set,
            on_child_request=self._submit_child_request,
            get_transparency=self._get_transparency_payload,
            on_uninstall=self._handle_lawful_uninstall,
            get_rewards=self._get_rewards_payload,
            on_reward_submit=self._handle_reward_submit,
            on_enroll=self._handle_ipc_enroll,
        )
        if self.dns_server is not None:
            try:
                self.dns_server.start()
            except OSError as exc:
                if self._strict_dns:
                    raise
                logger.warning("Không mở được DNS Proxy tại 127.0.0.1:%d (%s)", self.dns_server.bound_port, exc)
                self.dns_server = None

        if self.http_proxy_server is not None:
            try:
                self.http_proxy_server.start()
                logger.info("HTTP/HTTPS Path Proxy đang chạy tại 127.0.0.1:%d", self.http_proxy_server.bound_port)
            except OSError as exc:
                logger.warning("Không mở được HTTP/HTTPS Proxy (%s)", exc)
                self.http_proxy_server = None

        if self.dns_server is not None and self._enable_network_dns_guard and self.enforcer.should_lock_manual_dns():
            guard_st = self.network_guard.start()
            logger.info("NetworkDnsGuard: %s", guard_st.detail)
        elif self.store.get_json_state("dns_backup_v1"):
            # Phục hồi DNS gốc nếu lần chạy trước bị crash mà lần này tắt NetworkDnsGuard
            try:
                if self.network_guard.adapter_guard.restore():
                    logger.info("Đã khôi phục DNS card mạng từ bản sao lưu còn sót trước đó.")
            except Exception as exc:
                logger.warning("Không thể khôi phục DNS sao lưu cũ: %s", exc)

        self._start_ws_thread_if_ready()

    def stop(self) -> None:
        with self._state_lock:
            if self._stopped:
                return
            self._stopped = True
        self.stop_event.set()
        self.foreground_tracker.flush()
        self.network_guard.stop()
        if self.http_proxy_server is not None:
            self.http_proxy_server.stop()
        if self.dns_server is not None:
            self.dns_server.stop()
        if self._ipc_server is not None:
            self._ipc_server.shutdown()
            self._ipc_server.server_close()
            self._ipc_server = None
        self._stop_ws_thread()

    def run_forever(self) -> None:
        self.start()
        last_heartbeat = 0.0
        last_purge = 0.0
        try:
            while not self.stop_event.is_set():
                now = time.monotonic()
                # Đồng bộ với Server trước khi step_once ở chu kỳ đầu để lấy server_utc_ts & policy mới
                if self.sync_client and (last_heartbeat == 0.0 or (now - last_heartbeat) >= 60.0):
                    last_heartbeat = now
                    self.sync_once()
                if not self.step_once():
                    break
                if (now - last_purge) >= 3600.0:
                    last_purge = now
                    self.store.purge_old_sent_events(90)
                self.stop_event.wait(2.0)
        finally:
            self.stop()


def _build_default_coordinator(for_service: bool = False) -> AgentCoordinator:
    _load_env_files(for_service=for_service)
    db_path = _resolve_db_path(for_service=for_service)
    store = LocalStore(db_path)

    hmac_secret = (os.environ.get("OGK_HMAC_SECRET") or store.get_state("hmac_secret") or "").strip()
    if not hmac_secret:
        logger.warning(
            "Chưa có OGK_HMAC_SECRET (Agent chưa ghép đôi hoặc chưa cấu hình). "
            "Hãy chạy `python -m src.service --enroll <MA_8_KY_TU>` để tự động đồng bộ khóa HMAC từ OGK-Server."
        )
    server_url = os.environ.get("OGK_SERVER_URL") or store.get_state("server_url") or "https://localhost:8443"
    ca_path = _AGENT_DIR / "certs" / "ca.crt"
    sync_ca_path, pinned_sha256 = _resolve_tls_ca_and_pin(server_url, store)

    ipc_port = int(os.environ.get("OGK_IPC_PORT", str(DEFAULT_IPC_PORT)))
    dns_port = int(os.environ.get("OGK_DNS_PORT", "53"))
    enable_dns = os.environ.get("OGK_ENABLE_DNS", "1") != "0"
    strict_dns = os.environ.get("OGK_DNS_STRICT", "0") == "1"
    enable_os_lock = os.environ.get("OGK_ENABLE_OS_LOCK", "1" if for_service else "0") == "1"
    enable_network_dns_guard = os.environ.get(
        "OGK_ENABLE_NETWORK_DNS_GUARD",
        "1" if for_service else "0",
    ) == "1"
    enable_http_proxy = os.environ.get("OGK_ENABLE_HTTP_PROXY", "0") == "1"
    http_proxy_port = int(os.environ.get("OGK_HTTP_PROXY_PORT", "8888"))
    enable_https_inspection = os.environ.get("OGK_ENABLE_HTTPS_INSPECTION", "0") == "1"
    ca_key_path = _AGENT_DIR / "certs" / "ca.key"
    eye_break_interval_sec = float(os.environ.get("OGK_EYE_BREAK_INTERVAL_SEC", "1200"))
    ipc_token_file = _resolve_ipc_token_file(db_path, for_service=for_service)

    enforcer = PolicyEnforcer(store, hmac_secret)
    sync_client = SyncClient(
        server_url,
        store,
        enforcer,
        ca_cert_path=sync_ca_path,
        pinned_server_sha256=pinned_sha256,
    )
    return AgentCoordinator(
        store=store,
        enforcer=enforcer,
        sync_client=sync_client,
        ipc_port=ipc_port,
        dns_port=dns_port,
        enable_dns=enable_dns,
        enable_ws=True,
        enable_os_lock=enable_os_lock,
        strict_dns=strict_dns,
        enable_network_dns_guard=enable_network_dns_guard,
        enable_http_proxy=enable_http_proxy,
        http_proxy_port=http_proxy_port,
        enable_https_inspection=enable_https_inspection,
        ca_cert_path=ca_path if ca_path.exists() else None,
        ca_key_path=ca_key_path if ca_key_path.exists() else None,
        eye_break_interval_sec=eye_break_interval_sec,
        ipc_token_file=ipc_token_file,
    )


def _cmd_enroll(args: argparse.Namespace) -> int:
    _load_env_files(for_service=False)
    store = LocalStore(_resolve_db_path(for_service=False))
    # Không dùng fallback cứng 'dev-lab-hmac-secret': Server trả hmac_secret qua HTTPS khi POST /enroll thành công
    hmac_secret = (args.hmac_secret or os.environ.get("OGK_HMAC_SECRET") or store.get_state("hmac_secret") or "").strip()
    prev_url = (store.get_state("server_url") or "").strip().rstrip("/")
    server_url = args.server or os.environ.get("OGK_SERVER_URL") or prev_url or "https://localhost:8443"
    url_changed = bool(prev_url and server_url.strip().rstrip("/").lower() != prev_url.lower())
    sync_ca_path, default_pin = _resolve_tls_ca_and_pin(server_url, store, url_changed=url_changed)
    pinned = args.pin_sha256 or default_pin

    store.set_state("server_url", server_url)
    if hmac_secret:
        store.set_state("hmac_secret", hmac_secret)
    if pinned:
        store.set_state("pinned_server_sha256", pinned)
    elif url_changed and not _is_local_or_private_host(server_url):
        store.delete_state("pinned_server_sha256")

    enforcer = PolicyEnforcer(store, hmac_secret)
    client = SyncClient(
        server_url,
        store,
        enforcer,
        ca_cert_path=sync_ca_path,
        pinned_server_sha256=pinned,
    )
    try:
        fp = _get_or_create_device_fingerprint(store)
        res = client.enroll(args.enroll, fp, device_name=args.device_name)
        print(f"Ghép đôi thành công! device_id={res['device_id']} child_id={res.get('child_id')} ({res.get('child_name', 'Em')})")
        print(f"Policy version hiện tại: {store.get_policy_version()}")
        if res.get("hmac_secret"):
            print("Khóa HMAC chính sách : Đã đồng bộ tự động từ OGK-Server qua HTTPS.")
        if int(res.get("latest_policy_version", 0)) > store.get_policy_version():
            print("CẢNH BÁO: Chữ ký HMAC của Policy chưa khớp! Kiểm tra lại --hmac-secret / OGK_HMAC_SECRET.")
        print(f"DB lưu tại: {store.db_path}")
        return 0
    finally:
        client.close()
        store.close()


def _cmd_status() -> int:
    _load_env_files(for_service=False)
    db_path = _resolve_db_path(for_service=False)
    store = LocalStore(db_path)
    try:
        tok = store.get_state("ipc_token")
        tok_display = f"{tok[:6]}...({len(tok)} ký tự)" if tok else "(chưa tạo)"
        pinned = store.get_state("pinned_server_sha256")
        server_crt = _AGENT_DIR / "certs" / "server.crt"
        cur_crt_pin = _compute_cert_sha256(server_crt) if server_crt.is_file() else None
        pin_status = "(chưa ghim)"
        if pinned:
            if cur_crt_pin and pinned.lower() != cur_crt_pin.lower():
                pin_status = f"{pinned[:12]}... [CẢNH BÁO: LỆCH với agent/certs/server.crt!]"
            else:
                pin_status = f"{pinned[:12]}... (khớp)"
        print(f"DB Path          : {store.db_path}")
        print(f"Server URL       : {store.get_state('server_url', os.environ.get('OGK_SERVER_URL', 'https://localhost:8443'))}")
        print(f"Device ID        : {store.get_state('device_id', '(chưa enroll)')}")
        print(f"Child ID / Name  : {store.get_state('child_id', '(chưa enroll)')} / {store.get_state('child_name', 'Em')}")
        print(f"HMAC Secret      : {'đã cấu hình' if store.get_state('hmac_secret') else '(chưa có — cần enroll)'}")
        print(f"Cert SHA-256 Pin : {pin_status}")
        print(f"Policy Version   : {store.get_policy_version()}")
        print(f"Pending Events   : {len(store.get_pending_events(limit=1000))}")
        print(f"IPC Port / Token : {os.environ.get('OGK_IPC_PORT', DEFAULT_IPC_PORT)} / {tok_display}")
        print(f"IPC Token File   : {_resolve_ipc_token_file(db_path, for_service=False)}")
        return 0
    finally:
        store.close()


if sys.platform == "win32":
    try:
        import servicemanager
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
                self._coordinator: AgentCoordinator | None = None

            def SvcStop(self) -> None:  # noqa: N802
                self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
                if self._coordinator is not None:
                    # Chỉ đặt stop_event; run_forever() ở luồng SvcDoRun sẽ thực hiện stop() an toàn 1 lần
                    self._coordinator.stop_event.set()

            def SvcDoRun(self) -> None:  # noqa: N802
                servicemanager.LogMsg(
                    servicemanager.EVENTLOG_INFORMATION_TYPE,
                    servicemanager.PYS_SERVICE_STARTED,
                    (self._svc_name_, ""),
                )
                try:
                    self._coordinator = _build_default_coordinator(for_service=True)
                    self._coordinator.run_forever()
                except Exception as exc:
                    servicemanager.LogErrorMsg(f"OGKAgent Service gặp lỗi nghiêm trọng: {exc}")
                    raise
                finally:
                    if self._coordinator is not None:
                        if self._coordinator.sync_client is not None:
                            self._coordinator.sync_client.close()
                        self._coordinator.store.close()

    except ImportError:
        OGKWindowsService = None  # type: ignore[assignment]


def _main() -> int:
    parser = argparse.ArgumentParser(description="OGK-Agent Core & Windows Service")
    parser.add_argument("--console", action="store_true", help="Chạy ở chế độ console để kiểm thử")
    parser.add_argument("--enroll", metavar="CODE", help="Ghép đôi thiết bị bằng mã 8 ký tự từ Dashboard")
    parser.add_argument("--server", help="URL OGK-Server (mặc định https://localhost:8443)")
    parser.add_argument("--hmac-secret", help="OGK_HMAC_SECRET trùng với Server (tùy chọn — mặc định tự đồng bộ khi enroll)")
    parser.add_argument("--pin-sha256", help="SHA-256 fingerprint của server.crt (tùy chọn)")
    parser.add_argument("--device-name", help="Tên hiển thị của thiết bị trên Dashboard")
    parser.add_argument("--status", action="store_true", help="Xem trạng thái cấu hình cục bộ của Agent")
    args, unknown = parser.parse_known_args()

    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")

    if args.enroll:
        return _cmd_enroll(args)
    if args.status:
        return _cmd_status()
    if args.console:
        coord = _build_default_coordinator(for_service=False)
        token_file = _resolve_ipc_token_file(coord.store.db_path, for_service=False)
        print(f"OGK-Agent console đang chạy (IPC http://127.0.0.1:{coord._ipc_port}, token lưu tại {token_file})")
        try:
            coord.run_forever()
        except KeyboardInterrupt:
            coord.stop()
        finally:
            if coord.sync_client is not None:
                coord.sync_client.close()
            coord.store.close()
        return 0

    if sys.platform == "win32" and "OGKWindowsService" in globals() and OGKWindowsService:
        win32serviceutil.HandleCommandLine(OGKWindowsService)
        return 0

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
