"""Unit tests cho agent.src.service (IPC cục bộ, lệnh khẩn, đồng bộ & watchdog Tray UI)."""

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys
import time
import urllib.error
import urllib.request

import httpx
import pytest

AGENT_DIR = Path(__file__).resolve().parents[2] / "agent"
if str(AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(AGENT_DIR))

from src.local_store import LocalStore  # noqa: E402
from src.policy_enforcer import PolicyEnforcer, compute_policy_hmac  # noqa: E402
from src.service import DEFAULT_IPC_PORT, AgentCoordinator  # noqa: E402
from src.sync_client import SyncClient  # noqa: E402
from src.tray_ui import LocalHttpIPCClient  # noqa: E402

SECRET = "test-secret"


def test_ipc_auth_heartbeat_and_tray_watchdog(tmp_path: Path) -> None:
    store = LocalStore(tmp_path / "svc.db")
    enforcer = PolicyEnforcer(store, "secret")
    coord = AgentCoordinator(
        store=store,
        enforcer=enforcer,
        ipc_port=0,
        tray_timeout_sec=0.2,
        enable_dns=False,
        enable_ws=False,
    )
    coord.start()
    try:
        assert coord._ipc_server is not None
        port = coord._ipc_server.server_address[1]
        token = coord.ipc_state.ipc_token

        # 1. Thiếu token -> 401 Unauthorized
        req_unauth = urllib.request.Request(f"http://127.0.0.1:{port}/ipc/status")
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(req_unauth, timeout=2)
        assert exc_info.value.code == 401

        # 2. Gửi Tray heartbeat hợp lệ -> 200 OK
        req_hb = urllib.request.Request(
            f"http://127.0.0.1:{port}/ipc/tray-heartbeat",
            data=b"{}",
            headers={"X-OGK-Token": token},
            method="POST",
        )
        with urllib.request.urlopen(req_hb, timeout=2) as resp:
            assert resp.status == 200
            assert json.loads(resp.read().decode("utf-8"))["ok"] is True

        assert coord.step_once() is True

        # 3. Quá hạn Tray heartbeat -> Service tự dừng (F5 anti-abuse)
        time.sleep(0.25)
        assert coord.step_once() is False
        assert coord.stop_event.is_set() is True
    finally:
        coord.stop()
        store.close()


def test_tray_ui_local_http_ipc_full_interoperability(tmp_path: Path) -> None:
    signed_policy = {
        "policy_id": "pol_01",
        "policy_version": 2,
        "child_id": "child_01",
        "daily_quota_weekday_min": 90,
        "daily_quota_weekend_min": 120,
        "category_blocked_domains": ["social-sim.example"],
        "custom_blocked_domains": [],
        "permanent_whitelist_domains": ["111.gov.vn"],
        "offline_grace_days": 3,
        "offline_fallback": "fail-open",
    }
    signed_policy["signature_hmac"] = compute_policy_hmac(signed_policy, SECRET)
    state = {"req_status": "pending", "note": ""}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/heartbeat":
            return httpx.Response(
                200,
                json={
                    "latest_policy_version": 2,
                    "server_utc_ts": datetime.now(timezone.utc).timestamp(),
                    "pending_commands": [],
                },
            )
        if request.url.path == "/policy":
            return httpx.Response(200, json=signed_policy)
        if request.url.path == "/events":
            body = json.loads(request.content.decode("utf-8"))
            return httpx.Response(200, json={"ok": True, "accepted": len(body["events"])})
        if request.url.path == "/device/requests" and request.method == "POST":
            return httpx.Response(
                201,
                json={
                    "id": "srv-req-1",
                    "kind": "extra_time",
                    "requested_minutes": 15,
                    "reason": "Lam bai tap",
                    "status": "pending",
                    "parent_note": "",
                    "ts": datetime.now(timezone.utc).isoformat(),
                },
            )
        if request.url.path == "/device/requests" and request.method == "GET":
            return httpx.Response(
                200,
                json={
                    "requests": [
                        {
                            "id": "srv-req-1",
                            "kind": "extra_time",
                            "requested_minutes": 15,
                            "reason": "Lam bai tap",
                            "status": state["req_status"],
                            "parent_note": state["note"],
                            "ts": datetime.now(timezone.utc).isoformat(),
                        }
                    ]
                },
            )
        if request.url.path == "/device/uninstall":
            body = json.loads(request.content.decode("utf-8"))
            if body.get("parent_password") != "ParentSecret@2026":
                return httpx.Response(403, json={"detail": "Mật khẩu phụ huynh không đúng."})
            return httpx.Response(200, json={"ok": True, "authorized": True})
        return httpx.Response(404)

    store = LocalStore(tmp_path / "interop.db")
    store.set_state("device_id", "dev_01")
    store.set_state("child_id", "child_01")
    store.set_state("access_token", "tok_access")
    store.set_state("refresh_token", "tok_refresh")

    enforcer = PolicyEnforcer(store, SECRET)
    mock_http = httpx.Client(base_url="https://localhost:8443", transport=httpx.MockTransport(handler))
    sync_client = SyncClient("https://localhost:8443", store, enforcer, http_client=mock_http)

    coord = AgentCoordinator(
        store=store,
        enforcer=enforcer,
        sync_client=sync_client,
        ipc_port=0,
        enable_dns=False,
        enable_ws=False,
    )
    coord.start()
    try:
        assert coord._ipc_server is not None
        port = coord._ipc_server.server_address[1]
        tray_client = LocalHttpIPCClient(
            base_url=f"http://127.0.0.1:{port}",
            local_token=coord.ipc_state.ipc_token,
        )

        # 1. Heartbeat Tray UI (icon_visible=True)
        hb_res = tray_client.send_tray_heartbeat(icon_visible=True)
        assert hb_res["service_action"] == "CONTINUE"

        # 2. Đồng bộ policy & category_blocked_domains tự nạp vào DNS engine
        coord.step_once()
        coord.sync_once()
        assert "social-sim.example" in coord.dns_engine._category_domains

        # 3. Tray UI gửi yêu cầu xin thêm giờ -> Server duyệt -> Tray UI nhận phản hồi
        req_res = tray_client.submit_extra_time_request(15, "Lam bai tap")
        assert req_res["ok"] is True

        state["req_status"] = "approved"
        state["note"] = "Ba dong y 15 phut"
        coord.sync_once()

        coord._on_domain_blocked("social-sim.example", "Thuộc nhóm Mạng xã hội")
        agent_status = tray_client.get_status()
        assert agent_status.online is True
        assert agent_status.policy_id == "pol_01"
        assert len(agent_status.pending_block_events) == 1
        assert len(agent_status.parent_responses) == 1
        assert agent_status.parent_responses[0]["approved"] is True

        # 4. Màn hình minh bạch NT5
        transparency = tray_client.get_today_usage_and_audit()
        assert transparency["ok"] is True
        assert any("v0 lên v2" in lg["action"] for lg in transparency["audit_logs"])

        # 5. Gỡ cài đặt hợp pháp (phải giữ đúng thông báo lỗi tiếng Việt từ HTTP 403 JSON)
        bad_uninst = tray_client.request_lawful_uninstall("wrong-pass")
        assert bad_uninst["ok"] is False
        assert bad_uninst["error"] == "Mật khẩu phụ huynh không đúng."
        ok_uninst = tray_client.request_lawful_uninstall("ParentSecret@2026", "Doi may")
        assert ok_uninst["ok"] is True

        # 6. Tray icon bị ẩn -> Service dừng ngay (F5)
        stop_res = tray_client.send_tray_heartbeat(icon_visible=False)
        assert stop_res["service_action"] == "STOP_SERVICE_ANTI_ABUSE"
        assert coord.stop_event.is_set() is True
    finally:
        coord.stop()
        mock_http.close()
        store.close()


def test_ipc_default_port_alignment_and_token_file(tmp_path: Path) -> None:
    assert DEFAULT_IPC_PORT == 52111
    assert LocalHttpIPCClient().base_url == "http://127.0.0.1:52111"

    token_file = tmp_path / "ipc" / "ipc_token.txt"
    store = LocalStore(tmp_path / "tok.db")
    enforcer = PolicyEnforcer(store, SECRET)
    coord = AgentCoordinator(
        store=store,
        enforcer=enforcer,
        ipc_port=0,
        enable_dns=False,
        enable_ws=False,
        ipc_token_file=token_file,
    )
    try:
        assert token_file.read_text(encoding="utf-8") == coord.ipc_state.ipc_token
    finally:
        store.close()


def test_coordinator_gracefully_skips_dns_when_port_unavailable(tmp_path: Path) -> None:
    import socket

    blocker = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    blocker.bind(("127.0.0.1", 0))
    busy_port = int(blocker.getsockname()[1])

    store = LocalStore(tmp_path / "dns_busy.db")
    enforcer = PolicyEnforcer(store, SECRET)
    coord = AgentCoordinator(
        store=store,
        enforcer=enforcer,
        ipc_port=0,
        dns_port=busy_port,
        enable_dns=True,
        enable_ws=False,
        strict_dns=False,
    )
    try:
        coord.start()
        assert coord.dns_server is None
        assert coord._ipc_server is not None
    finally:
        coord.stop()
        blocker.close()
        store.close()


def test_offline_fail_closed_and_remote_commands(tmp_path: Path) -> None:
    store = LocalStore(tmp_path / "cmd.db")
    enforcer = PolicyEnforcer(store, SECRET)
    pol = {
        "policy_id": "pol_01",
        "policy_version": 1,
        "child_id": "child_01",
        "daily_quota_weekday_min": 90,
        "category_blocked_domains": ["social-sim.example"],
        "offline_grace_days": 2,
        "offline_fallback": "fail-closed",
    }
    pol["signature_hmac"] = compute_policy_hmac(pol, SECRET)
    enforcer.apply_policy(pol)

    # Đặt last_sync_utc quá 3 ngày -> quá hạn fail-closed
    expired_ts = (datetime.now(timezone.utc) - timedelta(days=3)).timestamp()
    store.set_state("last_sync_utc", str(expired_ts))

    sync_client = SyncClient("https://localhost:8443", store, enforcer, http_client=httpx.Client())
    coord = AgentCoordinator(
        store=store,
        enforcer=enforcer,
        sync_client=sync_client,
        enable_dns=False,
        enable_ws=False,
    )
    coord._refresh_identity_and_dns()
    coord.step_once()
    assert coord.ipc_state.screen_status["should_lock"] is True

    # Lệnh WIPE_LOCAL_DATA phải xóa cả DB lẫn cache trong bộ nhớ
    coord.handle_remote_command({"action": "WIPE_LOCAL_DATA"})
    assert store.get_policy() is None
    assert enforcer.current_policy is None
    assert coord.dns_engine._category_domains == set()

    sync_client.close()
    store.close()
