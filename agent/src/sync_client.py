"""Giao tiếp HTTPS (TLS 1.2+ & Certificate Pinning) và WebSocket với OGK-Server."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from datetime import datetime, timezone
import hashlib
import hmac
import json
import logging
from pathlib import Path
import socket
import ssl
import threading
from typing import Any

import httpx
import websockets

from src.local_store import LocalStore
from src.policy_enforcer import PolicyEnforcer

logger = logging.getLogger("ogk.sync_client")


def verify_cert_sha256_pin(cert_der_bytes: bytes, expected_sha256_hex: str) -> bool:
    """Kiểm tra SHA-256 fingerprint của chứng chỉ DER so với mã đã ghim (pin)."""
    if not expected_sha256_hex:
        return False
    actual = hashlib.sha256(cert_der_bytes).hexdigest().lower()
    return hmac.compare_digest(actual, expected_sha256_hex.strip().lower())


def build_tls_context(ca_cert_path: str | Path | None = None) -> ssl.SSLContext:
    """Tạo SSLContext bắt buộc TLS 1.2+ (tuyệt đối không tắt verify)."""
    ctx = ssl.create_default_context(
        cafile=str(ca_cert_path) if ca_cert_path else None
    )
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def _extract_der_cert(ssl_obj: Any) -> bytes | None:
    """Lấy chứng chỉ DER từ _ssl._SSLSocket (positional-only) hoặc ssl.SSLObject."""
    try:
        return ssl_obj.getpeercert(True)
    except TypeError:
        return ssl_obj.getpeercert(binary_form=True)


class SyncClient:
    """Đồng bộ Enrollment, Heartbeat, Policy, Events và WebSocket Commands."""

    def __init__(
        self,
        base_url: str,
        store: LocalStore,
        enforcer: PolicyEnforcer,
        ca_cert_path: str | Path | None = None,
        pinned_server_sha256: str | None = None,
        http_client: httpx.Client | None = None,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._store = store
        self._enforcer = enforcer
        self._ca_cert_path = Path(ca_cert_path) if ca_cert_path else None
        self._pinned_sha256 = pinned_server_sha256
        self._refresh_lock = threading.Lock()

        if http_client is not None:
            self._client = http_client
            self._owns_client = False
        else:
            verify: ssl.SSLContext | bool = (
                build_tls_context(self._ca_cert_path) if self._ca_cert_path else True
            )
            self._client = httpx.Client(
                base_url=self._base_url,
                verify=verify,
                timeout=10.0,
                event_hooks={"response": [self._verify_response_pin]},
            )
            self._owns_client = True

    def _auth_headers(self) -> dict[str, str]:
        token = self._store.get_state("access_token")
        return {"Authorization": f"Bearer {token}"} if token else {}

    def _verify_response_pin(self, resp: httpx.Response) -> None:
        """Nếu có cấu hình pin SHA-256 và socket thực, kiểm tra chứng chỉ peer."""
        if not self._pinned_sha256:
            return
        stream = resp.extensions.get("network_stream")
        if stream is None:
            return
        ssl_obj = stream.get_extra_info("ssl_object")
        if ssl_obj is not None:
            der_cert = _extract_der_cert(ssl_obj)
            if not der_cert or not verify_cert_sha256_pin(der_cert, self._pinned_sha256):
                raise ssl.SSLCertVerificationError("Certificate pinning mismatch!")

    def _verify_ws_pin(self, ws: Any) -> None:
        if not self._pinned_sha256:
            return
        transport = getattr(ws, "transport", None)
        if transport is None:
            return
        ssl_obj = transport.get_extra_info("ssl_object")
        if ssl_obj is not None:
            der_cert = _extract_der_cert(ssl_obj)
            if not der_cert or not verify_cert_sha256_pin(der_cert, self._pinned_sha256):
                raise ssl.SSLCertVerificationError("WebSocket certificate pinning mismatch!")

    def refresh_tokens(self) -> bool:
        """Xoay vòng cặp access/refresh token qua POST /enroll/refresh khi access_token hết hạn."""
        with self._refresh_lock:
            refresh_tok = self._store.get_state("refresh_token")
            if not refresh_tok:
                return False
            resp = self._client.post("/enroll/refresh", json={"refresh_token": refresh_tok})
            self._verify_response_pin(resp)
            if resp.status_code != 200:
                return False
            data = resp.json()
            if "access_token" in data:
                self._store.set_state("access_token", str(data["access_token"]))
            if "refresh_token" in data:
                self._store.set_state("refresh_token", str(data["refresh_token"]))
            return True

    def refresh_access_token(self) -> bool:
        """Alias tương thích cho refresh_tokens()."""
        return self.refresh_tokens()

    def _request(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        headers = dict(kwargs.pop("headers", {}) or {})
        headers.update(self._auth_headers())
        resp = self._client.request(method, path, headers=headers, **kwargs)
        self._verify_response_pin(resp)
        if resp.status_code == 401 and self._store.get_state("refresh_token"):
            if self.refresh_tokens():
                retry_headers = dict(headers)
                retry_headers.update(self._auth_headers())
                resp = self._client.request(method, path, headers=retry_headers, **kwargs)
                self._verify_response_pin(resp)
        resp.raise_for_status()
        return resp

    def enroll(
        self,
        enroll_code: str,
        device_fingerprint: str,
        device_name: str | None = None,
    ) -> dict[str, Any]:
        """Ghép đôi thiết bị bằng mã 8 ký tự và lưu token cục bộ."""
        payload: dict[str, Any] = {
            "code": enroll_code.strip().upper(),
            "device_fingerprint": device_fingerprint,
        }
        if device_name or socket.gethostname():
            payload["device_name"] = (device_name or socket.gethostname())[:80]

        resp = self._client.post("/enroll", json=payload)
        self._verify_response_pin(resp)
        resp.raise_for_status()
        data = resp.json()

        self._store.set_state("device_id", str(data["device_id"]))
        if "child_id" in data:
            self._store.set_state("child_id", str(data["child_id"]))
        if "policy_id" in data:
            self._store.set_state("policy_id", str(data["policy_id"]))
        self._store.set_state("access_token", str(data["access_token"]))
        self._store.set_state("refresh_token", str(data["refresh_token"]))
        self._store.set_state("device_fingerprint", device_fingerprint)
        self._store.set_state("last_sync_utc", str(datetime.now(timezone.utc).timestamp()))

        latest_ver = int(data.get("latest_policy_version", 0))
        if latest_ver > self._store.get_policy_version():
            self.fetch_policy()
        return data

    def fetch_policy(self) -> bool:
        """Tải Policy mới nhất từ Server và xác minh HMAC trước khi lưu."""
        resp = self._request("GET", "/policy")
        policy = resp.json()
        return self._enforcer.apply_policy(policy)

    def heartbeat(
        self,
        used_seconds_today: int,
        is_locked: bool,
        usage_day: str | None = None,
        app_group_usage: dict[str, int] | None = None,
    ) -> dict[str, Any]:
        """Gửi heartbeat 60s/lần; tự động kéo policy mới nếu lệch version."""
        payload: dict[str, Any] = {
            "device_id": self._store.get_state("device_id", ""),
            "policy_version": self._store.get_policy_version(),
            "used_seconds_today": int(used_seconds_today),
            "is_locked": is_locked,
            "agent_utc_ts": datetime.now(timezone.utc).timestamp(),
        }
        if usage_day:
            payload["usage_day"] = usage_day
        if app_group_usage:
            payload["app_group_usage"] = {str(k): int(v) for k, v in app_group_usage.items()}

        resp = self._request("POST", "/heartbeat", json=payload)
        data = resp.json()

        self._store.set_state("last_sync_utc", str(datetime.now(timezone.utc).timestamp()))
        latest_ver = int(data.get("latest_policy_version", 0))
        if latest_ver > self._store.get_policy_version() or self._enforcer.current_policy is None:
            self.fetch_policy()

        return data

    def flush_events(self, batch_size: int = 100) -> int:
        """Gửi lô sự kiện đang đợi (có idempotency_key) lên Server."""
        pending = self._store.get_pending_events(limit=batch_size)
        if not pending:
            return 0
        self._request("POST", "/events", json={"events": pending})
        keys = [ev["idempotency_key"] for ev in pending]
        return self._store.mark_events_sent(keys)

    def submit_device_request(
        self,
        kind: str,
        reason: str = "",
        requested_minutes: int | None = None,
        subject: str | None = None,
    ) -> dict[str, Any]:
        """Gửi yêu cầu 'Xin thêm giờ' / 'Trang bị chặn nhầm' (NT3) lên Server."""
        payload: dict[str, Any] = {"kind": kind, "reason": reason[:300]}
        if requested_minutes is not None:
            payload["requested_minutes"] = int(requested_minutes)
        if subject is not None:
            payload["subject"] = subject[:253]
        resp = self._request("POST", "/device/requests", json=payload)
        return resp.json()

    def submit_child_request(
        self,
        kind: str,
        requested_minutes: int | None = None,
        subject: str | None = None,
        reason: str = "",
    ) -> dict[str, Any]:
        """Wrapper tương thích trả về {ok, request} cho lời gọi theo chuẩn cũ."""
        req = self.submit_device_request(
            kind=kind,
            reason=reason,
            requested_minutes=requested_minutes,
            subject=subject,
        )
        return {"ok": True, "request": req}

    def list_device_requests(self) -> list[dict[str, Any]]:
        """Lấy danh sách phản hồi của phụ huynh cho các yêu cầu từ thiết bị."""
        resp = self._request("GET", "/device/requests")
        return list(resp.json().get("requests", []))

    def list_child_requests(self) -> list[dict[str, Any]]:
        """Alias tương thích cho list_device_requests()."""
        return self.list_device_requests()

    def list_device_rewards(self) -> list[dict[str, Any]]:
        """Lấy danh sách nhiệm vụ thưởng giờ của trẻ (F1 CÓ THÌ TỐT)."""
        resp = self._request("GET", "/device/rewards")
        return list(resp.json().get("tasks", []))

    def submit_device_reward(self, task_id: str, note: str = "") -> dict[str, Any]:
        """Báo phụ huynh rằng trẻ đã hoàn thành nhiệm vụ thưởng giờ (F1 CÓ THÌ TỐT)."""
        resp = self._request("POST", f"/device/rewards/{task_id}/submit", json={"note": note[:300]})
        return resp.json()

    def request_lawful_uninstall(self, parent_password: str, reason: str = "") -> dict[str, Any]:
        """Xác thực mật khẩu phụ huynh với Server trước khi gỡ cài đặt hợp pháp (F4)."""
        headers = self._auth_headers()
        resp = self._client.post(
            "/device/uninstall",
            json={"parent_password": parent_password, "reason": reason[:200]},
            headers=headers,
        )
        self._verify_response_pin(resp)
        if resp.status_code == 401 and self._store.get_state("refresh_token") and self.refresh_tokens():
            resp = self._client.post(
                "/device/uninstall",
                json={"parent_password": parent_password, "reason": reason[:200]},
                headers=self._auth_headers(),
            )
            self._verify_response_pin(resp)
        if resp.status_code == 403:
            detail = resp.json().get("detail", "Mật khẩu phụ huynh không đúng.")
            return {"ok": False, "error": str(detail)}
        resp.raise_for_status()
        return resp.json()

    def is_offline_grace_expired(self) -> tuple[bool, str]:
        """Kiểm tra đã quá hạn offline_grace_days chưa và trả về chế độ fallback."""
        policy = self._enforcer.current_policy or {}
        grace_days = int(policy.get("offline_grace_days", 3))
        fallback = str(policy.get("offline_fallback", "fail-open"))

        last_sync_raw = self._store.get_state("last_sync_utc")
        if not last_sync_raw:
            return False, fallback
        elapsed_days = (datetime.now(timezone.utc).timestamp() - float(last_sync_raw)) / 86400.0
        return elapsed_days > grace_days, fallback

    async def listen_commands_ws(
        self,
        on_command: Callable[[dict[str, Any]], Awaitable[None] | None],
        stop_event: threading.Event,
    ) -> None:
        """Kết nối WebSocket /commands nhận lệnh khẩn (< 5s)."""
        ws_url = self._base_url.replace("https://", "wss://").replace("http://", "ws://") + "/commands"
        ssl_ctx = build_tls_context(self._ca_cert_path) if ws_url.startswith("wss://") else None

        while not stop_event.is_set():
            if not self._store.get_state("access_token"):
                await asyncio.sleep(1.0)
                continue
            try:
                async with websockets.connect(
                    ws_url,
                    additional_headers=self._auth_headers(),
                    ssl=ssl_ctx,
                    ping_interval=20,
                    ping_timeout=10,
                ) as ws:
                    self._verify_ws_pin(ws)
                    while not stop_event.is_set():
                        try:
                            raw = await asyncio.wait_for(ws.recv(), timeout=1.0)
                        except asyncio.TimeoutError:
                            continue
                        cmd = json.loads(raw)
                        res = on_command(cmd)
                        if asyncio.iscoroutine(res):
                            await res
            except websockets.exceptions.ConnectionClosedError as exc:
                if getattr(exc, "code", None) == 4401:
                    try:
                        self.refresh_tokens()
                    except Exception:
                        pass
                await asyncio.sleep(2.0)
            except Exception as exc:
                logger.debug("WebSocket /commands tạm gián đoạn: %s", exc)
                await asyncio.sleep(2.0)

    def close(self) -> None:
        if self._owns_client:
            self._client.close()
