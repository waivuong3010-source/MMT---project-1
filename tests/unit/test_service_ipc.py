"""Unit tests cho agent.src.service (IPC cục bộ, lệnh khẩn & watchdog Tray UI)."""

import json
from pathlib import Path
import sys
import time
import urllib.error
import urllib.request

import pytest

AGENT_DIR = Path(__file__).resolve().parents[2] / "agent"
if str(AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(AGENT_DIR))

from src.local_store import LocalStore  # noqa: E402
from src.policy_enforcer import PolicyEnforcer  # noqa: E402
from src.service import AgentCoordinator  # noqa: E402


def test_ipc_auth_heartbeat_and_tray_watchdog(tmp_path: Path) -> None:
    store = LocalStore(tmp_path / "svc.db")
    enforcer = PolicyEnforcer(store, "secret")
    coord = AgentCoordinator(
        store=store,
        enforcer=enforcer,
        ipc_port=0,
        tray_timeout_sec=0.2,
        enable_dns=False,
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
