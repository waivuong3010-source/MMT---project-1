"""Windows Service (LocalSystem), kênh IPC cục bộ và điều phối lõi OGK-Agent."""

from __future__ import annotations

import argparse
import asyncio
from collections import deque
from datetime import datetime, timezone
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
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


def _load_env_files() -> None:
    """Nạp biến môi trường từ ProgramData/agent.env hoặc agent/.env nếu có."""
    candidates = [
        Path(r"C:\ProgramData\OGK-Agent\agent.env"),
        _AGENT_DIR / ".env",
    ]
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
        self.child_requests: deque[dict[str, Any]] = deque(maxlen=50)
        self.app_group_usage: list[dict[str, Any]] = []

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

    def get_tray_status_payload(self) -> dict[str, Any]:
        """Trả về payload đầy đủ tương thích cả Tray UI (AgentStatus) lẫn legacy IPC."""
        with self._lock:
            st = dict(self.screen_status)
            notifications = list(self.notifications)
            self.notifications.clear()
            block_events = list(self.pending_block_events)
            self.pending_block_events.clear()
            responses = list(self.parent_responses)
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

    def record_tray_heartbeat(self, idle_seconds: float | None = None) -> None:
        now = time.monotonic()
        with self._lock:
            self.tray_seen = True
            self.tray_icon_hidden = False
            self.last_tray_heartbeat = now
            if idle_seconds is not None:
                self.external_idle_seconds = max(0.0, float(idle_seconds))
                self.external_idle_ts = now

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
    on_uninstall: Callable[[str, str], tuple[int, dict[str, Any]]] | None = None,
    get_rewards: Callable[[], dict[str, Any]] | None = None,
    on_reward_submit: Callable[[str, str], tuple[int, dict[str, Any]]] | None = None,
    on_enroll: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
) -> ThreadingHTTPServer:
    """Khởi chạy HTTP IPC cục bộ bảo vệ bằng X-OGK-Token / X-OGK-Local-Token."""

    class IPCHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _authorized(self) -> bool:
            token = (
                self.headers.get("X-OGK-Token")
                or self.headers.get("X-OGK-Local-Token")
                or ""
            )
            return secrets.compare_digest(token, ipc_state.ipc_token)

        def _send_json(self, code: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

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
                return {}

        def do_GET(self) -> None:  # noqa: N802
            if not self._authorized():
                self._send_json(401, {"error": "unauthorized"})
                return
            path = self.path.split("?", 1)[0]
            if path == "/ipc/status":
                self._send_json(200, ipc_state.get_tray_status_payload())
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
                idle_val = float(raw_idle) if isinstance(raw_idle, (int, float)) else None
                ipc_state.record_tray_heartbeat(idle_seconds=idle_val)
                self._send_json(200, {"ok": True, "service_action": "CONTINUE"})
                return

            if path == "/ipc/requests/extra-time":
                if on_child_request is not None:
                    res = on_child_request("extra_time", data)
                    self._send_json(200 if not res.get("queued") else 202, res)
                    return
                with ipc_state._lock:
                    ipc_state.child_requests.append({"kind": "extra_time", **data})
                self._send_json(202, {"ok": True, "queued": True})
                return

            if path == "/ipc/requests/false-positive":
                if on_child_request is not None:
                    res = on_child_request("false_positive", data)
                    self._send_json(200 if not res.get("queued") else 202, res)
                    return
                with ipc_state._lock:
                    ipc_state.child_requests.append({"kind": "false_positive", **data})
                self._send_json(202, {"ok": True, "queued": True})
                return

            if path == "/ipc/request":
                with ipc_state._lock:
                    ipc_state.child_requests.append(data)
                self._send_json(202, {"ok": True, "queued": True})
                return

            if path == "/ipc/uninstall":
                if on_uninstall is not None:
                    code, payload = on_uninstall(
                        str(data.get("parent_password", "")),
                        str(data.get("reason", "")),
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

        self.tracker = ScreenTimeTracker(store, enforcer, eye_break_interval_sec=eye_break_interval_sec)
        self.app_controller = AppController(
            store,
            enforcer,
            on_block=self._on_app_blocked,
        )
        self.foreground_tracker = ForegroundAppTracker(store, enforcer)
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
        self.http_proxy_server = (
            LocalHttpProxyServer(
                self.http_proxy_engine,
                enforcer,
                host="127.0.0.1",
                port=http_proxy_port,
                enable_https_inspection=enable_https_inspection,
                ca_cert_path=ca_cert_path,
                ca_key_path=ca_key_path,
                upstream_ca_path=ca_cert_path,
                now_utc_fn=self.tracker.effective_utc_dt,
            )
            if enable_http_proxy
            else None
        )
        self._enable_network_dns_guard = enable_network_dns_guard
        self._foreground_identity_fn = foreground_identity_fn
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
            "device_id": device_id,
            "child_id": child_id,
            "type": event_type,
            "subject": subject[:64],
            "duration_sec": int(duration_sec),
            "policy_id": self._current_policy_id(),
        })

    def _submit_child_request(self, kind: str, data: dict[str, Any]) -> dict[str, Any]:
        reason = str(data.get("reason", "")).strip()
        minutes = int(data["requested_minutes"]) if kind == "extra_time" and "requested_minutes" in data else None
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
        start_local = datetime.now().astimezone().replace(hour=0, minute=0, second=0, microsecond=0)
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

    def _handle_lawful_uninstall(self, parent_password: str, reason: str) -> tuple[int, dict[str, Any]]:
        if not self.sync_client or not self.store.get_state("access_token"):
            return 503, {"ok": False, "error": "Thiết bị chưa ghép đôi hoặc chưa kết nối OGK-Server."}
        try:
            res = self.sync_client.request_lawful_uninstall(parent_password, reason)
            if res.get("ok"):
                self.store.add_audit_log("Phụ huynh", "Xác thực gỡ cài đặt hợp pháp thành công")
                return 200, res
            return 403, res
        except Exception as exc:
            return 503, {"ok": False, "error": f"Lỗi kết nối OGK-Server: {exc}"}

    def _get_rewards_payload(self) -> dict[str, Any]:
        if not self.sync_client or not self.store.get_state("access_token"):
            return {"ok": True, "tasks": []}
        try:
            return {"ok": True, "tasks": self.sync_client.list_device_rewards()}
        except Exception as exc:
            return {"ok": False, "error": f"Lỗi kết nối OGK-Server: {exc}", "tasks": []}

    def _handle_reward_submit(self, task_id: str, note: str) -> tuple[int, dict[str, Any]]:
        if not self.sync_client or not self.store.get_state("access_token"):
            return 503, {"ok": False, "error": "Thiết bị chưa ghép đôi hoặc chưa kết nối OGK-Server."}
        if not task_id.strip():
            return 400, {"ok": False, "error": "Thiếu task_id."}
        try:
            task = self.sync_client.submit_device_reward(task_id.strip(), note)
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
            self._refresh_identity_and_dns()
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
            if self.sync_client and self.store.get_state("access_token"):
                try:
                    if self.sync_client.fetch_policy():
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
        elif action == "WIPE_LOCAL_DATA":
            self.store.wipe_all()
            self.enforcer._policy = None
            self.dns_engine.set_category_domains(set())
            self.tracker.reset_for_wipe()
            self._last_policy_version = 0
            self._was_locked = False
            self.ipc_state.update_identity(child_name="Em", device_id="unknown", policy_id="none")
            self.ipc_state.push_notification(
                "info",
                "Đã xóa dữ liệu cục bộ",
                "Dữ liệu hoạt động trên thiết bị này đã được xóa theo yêu cầu của Ba/Mẹ.",
            )

    def sync_once(self) -> None:
        """Thực hiện một chu kỳ đồng bộ với OGK-Server (heartbeat, policy, events, requests)."""
        if not self.sync_client or not self.store.get_state("access_token"):
            return
        try:
            with self.ipc_state._lock:
                used_sec = int(self.ipc_state.screen_status["used_seconds"])
                is_locked = bool(self.ipc_state.screen_status["should_lock"])

            hb = self.sync_client.heartbeat(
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

            self.sync_client.flush_events(batch_size=500)

            for req in self.store.get_unsynced_child_requests():
                try:
                    srv = self.sync_client.submit_device_request(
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

            srv_requests = self.sync_client.list_device_requests()
            new_responses = self.store.sync_server_requests_and_pop_responses(srv_requests)
            self.ipc_state.push_parent_responses(new_responses)
        except Exception as exc:
            self.ipc_state.online = False
            logger.debug("Đồng bộ OGK-Server tạm gián đoạn: %s", exc)

    def step_once(self) -> bool:
        """Chạy 1 chu kỳ kiểm tra. Trả về False nếu Tray UI mất tín hiệu (F5)."""
        offline_reason = ""
        if self.sync_client and self.store.get_state("last_sync_utc"):
            expired, fallback = self.sync_client.is_offline_grace_expired()
            if expired and fallback == "fail-closed":
                offline_reason = "Đã quá hạn ngoại tuyến cho phép; cần kết nối lại OGK-Server."

        if self._enable_network_dns_guard and self.dns_server is not None:
            self.network_guard.set_enabled(self.enforcer.should_lock_manual_dns())

        fg_name, fg_exe = self._foreground_identity_fn()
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

        if status.should_lock and not self._was_locked:
            self._enqueue_agent_event("locked", status.lock_reason or "locked")
            self.ipc_state.push_notification("locked", "Tạm khóa máy tính", status.lock_reason)
            if self._enable_os_lock and not session_locked:
                lock_windows_workstation()
        self._was_locked = status.should_lock

        if not status.parent_paused:
            self.app_controller.scan_and_enforce(exhausted_groups=self.tracker.exhausted_app_groups())
        self.foreground_tracker.tick(is_paused=session_locked or status.should_lock or status.parent_paused)

        now_mono = time.monotonic()
        if (now_mono - self._last_network_guard_check) >= 5.0:
            self._last_network_guard_check = now_mono
            self.network_guard.tick()

        if self.ipc_state.tray_seen and not self.ipc_state.is_tray_alive(self.tray_timeout_sec):
            self.stop_event.set()
            return False

        return True

    def _run_ws_loop(self) -> None:
        assert self.sync_client is not None
        asyncio.run(
            self.sync_client.listen_commands_ws(
                on_command=self.handle_remote_command,
                stop_event=self.stop_event,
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

        if self.sync_client is not None and self._enable_ws:
            self._ws_thread = threading.Thread(target=self._run_ws_loop, daemon=True)
            self._ws_thread.start()

    def stop(self) -> None:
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
        if self._ws_thread is not None and self._ws_thread.is_alive():
            self._ws_thread.join(timeout=3.0)

    def run_forever(self) -> None:
        self.start()
        last_heartbeat = 0.0
        last_purge = 0.0
        try:
            while not self.stop_event.is_set():
                if not self.step_once():
                    break
                now = time.monotonic()
                if self.sync_client and (last_heartbeat == 0.0 or (now - last_heartbeat) >= 60.0):
                    last_heartbeat = now
                    self.sync_once()
                if (now - last_purge) >= 3600.0:
                    last_purge = now
                    self.store.purge_old_sent_events(90)
                self.stop_event.wait(2.0)
        finally:
            self.stop()


def _build_default_coordinator(for_service: bool = False) -> AgentCoordinator:
    _load_env_files()
    db_path = _resolve_db_path(for_service=for_service)
    store = LocalStore(db_path)

    hmac_secret = os.environ.get("OGK_HMAC_SECRET") or store.get_state("hmac_secret")
    if not hmac_secret:
        logger.warning(
            "Thiếu OGK_HMAC_SECRET — đang dùng khóa lab tạm thời. Hãy thiết lập OGK_HMAC_SECRET khớp OGK-Server."
        )
        hmac_secret = "dev-lab-hmac-secret"
    server_url = os.environ.get("OGK_SERVER_URL") or store.get_state("server_url") or "https://localhost:8443"
    ca_path = _AGENT_DIR / "certs" / "ca.crt"
    server_crt = _AGENT_DIR / "certs" / "server.crt"

    pinned_sha256 = os.environ.get("OGK_SERVER_SHA256") or store.get_state("pinned_server_sha256")
    if not pinned_sha256 and os.environ.get("OGK_AUTO_PIN_CERT", "1") != "0" and server_crt.is_file():
        pinned_sha256 = _compute_cert_sha256(server_crt)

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
        ca_cert_path=ca_path if ca_path.exists() else None,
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
    _load_env_files()
    store = LocalStore(_resolve_db_path(for_service=False))
    hmac_secret = args.hmac_secret or os.environ.get("OGK_HMAC_SECRET") or store.get_state("hmac_secret")
    if not hmac_secret:
        logger.warning(
            "Thiếu --hmac-secret / OGK_HMAC_SECRET — đang dùng khóa lab tạm thời. Hãy truyền khóa khớp OGK-Server."
        )
        hmac_secret = "dev-lab-hmac-secret"
    server_url = args.server or os.environ.get("OGK_SERVER_URL") or store.get_state("server_url") or "https://localhost:8443"
    ca_path = _AGENT_DIR / "certs" / "ca.crt"
    server_crt = _AGENT_DIR / "certs" / "server.crt"
    pinned = args.pin_sha256 or os.environ.get("OGK_SERVER_SHA256")
    if not pinned and os.environ.get("OGK_AUTO_PIN_CERT", "1") != "0" and server_crt.is_file():
        pinned = _compute_cert_sha256(server_crt)

    store.set_state("server_url", server_url)
    store.set_state("hmac_secret", hmac_secret)
    if pinned:
        store.set_state("pinned_server_sha256", pinned)

    enforcer = PolicyEnforcer(store, hmac_secret)
    client = SyncClient(
        server_url,
        store,
        enforcer,
        ca_cert_path=ca_path if ca_path.exists() else None,
        pinned_server_sha256=pinned,
    )
    try:
        fp = _get_or_create_device_fingerprint(store)
        res = client.enroll(args.enroll, fp, device_name=args.device_name)
        print(f"Ghép đôi thành công! device_id={res['device_id']} child_id={res.get('child_id')}")
        print(f"Policy version hiện tại: {store.get_policy_version()}")
        if int(res.get("latest_policy_version", 0)) > store.get_policy_version():
            print("CẢNH BÁO: Chữ ký HMAC của Policy chưa khớp! Kiểm tra lại --hmac-secret / OGK_HMAC_SECRET.")
        print(f"DB lưu tại: {store.db_path}")
        return 0
    finally:
        client.close()
        store.close()


def _cmd_status() -> int:
    _load_env_files()
    db_path = _resolve_db_path(for_service=False)
    store = LocalStore(db_path)
    try:
        print(f"DB Path          : {store.db_path}")
        print(f"Server URL       : {store.get_state('server_url', os.environ.get('OGK_SERVER_URL', 'https://localhost:8443'))}")
        print(f"Device ID        : {store.get_state('device_id', '(chưa enroll)')}")
        print(f"Child ID         : {store.get_state('child_id', '(chưa enroll)')}")
        print(f"Policy Version   : {store.get_policy_version()}")
        print(f"Pending Events   : {len(store.get_pending_events(limit=1000))}")
        print(f"IPC Port / Token : {os.environ.get('OGK_IPC_PORT', DEFAULT_IPC_PORT)} / {store.get_state('ipc_token', '(chưa tạo)')}")
        print(f"IPC Token File   : {_resolve_ipc_token_file(db_path, for_service=False)}")
        return 0
    finally:
        store.close()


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
                self._coordinator = _build_default_coordinator(for_service=True)
                try:
                    self._coordinator.run_forever()
                finally:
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
    parser.add_argument("--hmac-secret", help="OGK_HMAC_SECRET trùng với Server")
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
        ipc_tok = coord.ipc_state.ipc_token
        print(f"OGK-Agent console đang chạy (IPC http://127.0.0.1:{coord._ipc_port}, OGK_IPC_TOKEN={ipc_tok})")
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
