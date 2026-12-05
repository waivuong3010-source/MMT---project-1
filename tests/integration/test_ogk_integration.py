"""5 kịch bản Kiểm thử Tích hợp (Integration Tests) cho hệ thống OGK (Thành viên 3).

Bao phủ đủ 5 kịch bản bắt buộc trong docs/TODO.md & tests/README.md:
1. Enrollment: Tạo mã 8 ký tự (hạn 10p) -> Agent enroll + fingerprint -> cấp token -> thu hồi.
2. Heartbeat & Policy Sync (< 60s): Đổi policy trên Server (tăng version + ký HMAC) -> Agent đồng bộ.
3. WebSocket Lệnh khẩn (< 5s): Đẩy LOCK_NOW / UNLOCK_NOW / ADD_15_MIN từ Dashboard xuống Agent.
4. Offline Cache & Idempotency Sync: Mất mạng -> Agent áp cache + đệm sự kiện -> sync không trùng.
5. Xóa dữ liệu toàn phần: "Xóa toàn bộ dữ liệu của con tôi" xóa sạch trên cả Server và Agent cache.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
import unittest
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Set


def _sign_hmac(policy: Dict[str, Any], secret: bytes) -> str:
    payload = {k: v for k, v in policy.items() if k != "signature_hmac"}
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hmac.new(secret, raw, hashlib.sha256).hexdigest()


@dataclass
class SimulatedOGKServer:
    """Mô phỏng hành vi tích hợp chuẩn TECH_CONTRACT.md (thay bằng FastAPI TestClient khi TV2 hoàn thiện)."""

    hmac_secret: bytes = b"ogk-integration-hmac-key"
    enroll_codes: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    devices: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    policies: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    events: List[Dict[str, Any]] = field(default_factory=list)
    seen_idempotency_keys: Set[str] = field(default_factory=set)
    ws_queues: Dict[str, List[Dict[str, Any]]] = field(default_factory=dict)
    online: bool = True

    def create_enroll_code(self, child_id: str, now: Optional[datetime] = None) -> str:
        now = now or datetime.now(timezone.utc)
        code = secrets.token_hex(4).upper()  # 8 ký tự
        self.enroll_codes[code] = {
            "child_id": child_id,
            "expires_at": now + timedelta(minutes=10),
            "used": False,
        }
        return code

    def enroll_device(
        self, code: str, device_fingerprint: str, now: Optional[datetime] = None
    ) -> Dict[str, Any]:
        now = now or datetime.now(timezone.utc)
        rec = self.enroll_codes.get(code)
        if not rec or rec["used"] or now > rec["expires_at"]:
            return {"ok": False, "error": "INVALID_OR_EXPIRED_CODE"}
        rec["used"] = True
        device_id = f"dev_{len(self.devices) + 1:02d}"
        access_token = secrets.token_urlsafe(24)
        refresh_token = secrets.token_urlsafe(32)
        self.devices[device_id] = {
            "device_id": device_id,
            "child_id": rec["child_id"],
            "fingerprint_hash": hashlib.sha256(device_fingerprint.encode()).hexdigest(),
            "access_token": access_token,
            "refresh_token": refresh_token,
            "revoked": False,
        }
        self.ws_queues[device_id] = []
        return {
            "ok": True,
            "device_id": device_id,
            "access_token": access_token,
            "refresh_token": refresh_token,
            "expires_in_sec": 900,  # 15 phút
        }

    def revoke_device(self, device_id: str) -> bool:
        if device_id in self.devices:
            self.devices[device_id]["revoked"] = True
            return True
        return False

    def publish_policy(self, child_id: str, policy_body: Dict[str, Any]) -> Dict[str, Any]:
        current = self.policies.get(child_id, {"policy_version": 0})
        new_policy = dict(policy_body)
        new_policy["child_id"] = child_id
        new_policy["policy_version"] = int(current["policy_version"]) + 1
        new_policy["signature_hmac"] = _sign_hmac(new_policy, self.hmac_secret)
        self.policies[child_id] = new_policy
        return new_policy

    def heartbeat(self, device_id: str, token: str, agent_policy_version: int) -> Dict[str, Any]:
        if not self.online:
            raise ConnectionError("OGK-Server unreachable")
        dev = self.devices.get(device_id)
        if not dev or dev["revoked"] or dev["access_token"] != token:
            return {"ok": False, "error": "UNAUTHORIZED"}
        latest = self.policies.get(dev["child_id"], {"policy_version": 0})
        return {
            "ok": True,
            "latest_policy_version": latest["policy_version"],
            "server_utc_ts": datetime.now(timezone.utc).isoformat(),
            "needs_policy_sync": latest["policy_version"] > agent_policy_version,
        }

    def get_policy(self, device_id: str, token: str) -> Dict[str, Any]:
        dev = self.devices[device_id]
        if dev["revoked"] or dev["access_token"] != token:
            raise PermissionError("UNAUTHORIZED")
        return self.policies[dev["child_id"]]

    def push_ws_command(self, device_id: str, command: str, payload: Optional[Dict[str, Any]] = None) -> None:
        self.ws_queues[device_id].append(
            {
                "command": command,
                "payload": payload or {},
                "sent_monotonic": time.monotonic(),
            }
        )

    def ingest_events(self, batch: List[Dict[str, Any]]) -> Dict[str, int]:
        if not self.online:
            raise ConnectionError("OGK-Server unreachable")
        inserted = 0
        duplicates = 0
        for ev in batch:
            key = ev["idempotency_key"]
            if key in self.seen_idempotency_keys:
                duplicates += 1
                continue
            self.seen_idempotency_keys.add(key)
            self.events.append(ev)
            inserted += 1
        return {"inserted": inserted, "duplicates": duplicates}

    def wipe_all_child_data(self, child_id: str) -> Dict[str, Any]:
        self.events = [e for e in self.events if e.get("child_id") != child_id]
        targeted_devices = [
            d_id for d_id, d in self.devices.items() if d["child_id"] == child_id and not d["revoked"]
        ]
        for d_id in targeted_devices:
            self.push_ws_command(d_id, "WIPE_LOCAL_DATA", {"child_id": child_id})
        return {"ok": True, "wiped_devices": targeted_devices}


@dataclass
class SimulatedOGKAgent:
    """Mô phỏng OGK-Agent cục bộ (local cache + event queue + WebSocket command handler)."""

    hmac_secret: bytes = b"ogk-integration-hmac-key"
    device_id: str = ""
    access_token: str = ""
    cached_policy: Optional[Dict[str, Any]] = None
    local_event_queue: List[Dict[str, Any]] = field(default_factory=list)
    is_locked: bool = False
    extra_minutes_granted: int = 0

    def sync_policy_if_needed(self, server: SimulatedOGKServer) -> bool:
        current_ver = int(self.cached_policy["policy_version"]) if self.cached_policy else 0
        hb = server.heartbeat(self.device_id, self.access_token, current_ver)
        if not hb.get("ok") or not hb.get("needs_policy_sync"):
            return False
        pol = server.get_policy(self.device_id, self.access_token)
        expected = _sign_hmac(pol, self.hmac_secret)
        if not hmac.compare_digest(pol["signature_hmac"], expected):
            raise ValueError("HMAC verification failed")
        self.cached_policy = pol
        return True

    def consume_ws_commands(self, server: SimulatedOGKServer) -> List[float]:
        latencies: List[float] = []
        queue = server.ws_queues.get(self.device_id, [])
        while queue:
            msg = queue.pop(0)
            latencies.append(time.monotonic() - msg["sent_monotonic"])
            cmd = msg["command"]
            if cmd == "LOCK_NOW":
                self.is_locked = True
            elif cmd == "UNLOCK_NOW":
                self.is_locked = False
            elif cmd == "ADD_15_MIN":
                self.extra_minutes_granted += 15
            elif cmd == "WIPE_LOCAL_DATA":
                self.local_event_queue.clear()
                self.cached_policy = None
        return latencies

    def flush_events(self, server: SimulatedOGKServer, clear_after: bool = True) -> Dict[str, int]:
        res = server.ingest_events(list(self.local_event_queue))
        if clear_after:
            self.local_event_queue.clear()
        return res


class TestOGKIntegrationScenarios(unittest.TestCase):
    def setUp(self) -> None:
        self.server = SimulatedOGKServer()
        self.agent = SimulatedOGKAgent()

    def test_scenario_1_enrollment_lifecycle_and_revocation(self) -> None:
        now = datetime(2026, 12, 5, 10, 0, tzinfo=timezone.utc)
        code = self.server.create_enroll_code("child_01", now=now)
        self.assertEqual(len(code), 8)

        # Mã hết hạn sau 10 phút phải bị từ chối
        expired = self.server.enroll_device(code, "fp-win11-01", now=now + timedelta(minutes=11))
        self.assertFalse(expired["ok"])

        # Ghép đôi hợp lệ trong hạn 10 phút
        ok = self.server.enroll_device(code, "fp-win11-01", now=now + timedelta(minutes=2))
        self.assertTrue(ok["ok"])
        self.assertEqual(ok["expires_in_sec"], 900)

        # Không thể dùng lại mã đã ghép
        reused = self.server.enroll_device(code, "fp-win11-02", now=now + timedelta(minutes=3))
        self.assertFalse(reused["ok"])

        # Thu hồi thiết bị -> heartbeat bị từ chối
        self.server.revoke_device(ok["device_id"])
        hb = self.server.heartbeat(ok["device_id"], ok["access_token"], 0)
        self.assertFalse(hb["ok"])

    def test_scenario_2_heartbeat_and_hmac_policy_sync_under_60s(self) -> None:
        code = self.server.create_enroll_code("child_01")
        enrolled = self.server.enroll_device(code, "fp-win11-01")
        self.agent.device_id = enrolled["device_id"]
        self.agent.access_token = enrolled["access_token"]

        self.server.publish_policy(
            "child_01",
            {"policy_id": "pol_01", "daily_quota_weekday_min": 90, "safesearch_enforced": True},
        )
        t0 = time.monotonic()
        synced = self.agent.sync_policy_if_needed(self.server)
        elapsed = time.monotonic() - t0

        self.assertTrue(synced)
        self.assertLess(elapsed, 60.0)
        self.assertIsNotNone(self.agent.cached_policy)
        self.assertEqual(self.agent.cached_policy["policy_version"], 1)

    def test_scenario_3_websocket_emergency_commands_under_5s(self) -> None:
        code = self.server.create_enroll_code("child_01")
        enrolled = self.server.enroll_device(code, "fp-win11-01")
        self.agent.device_id = enrolled["device_id"]
        self.agent.access_token = enrolled["access_token"]

        self.server.push_ws_command(self.agent.device_id, "LOCK_NOW")
        lat1 = self.agent.consume_ws_commands(self.server)
        self.assertTrue(self.agent.is_locked)
        self.assertTrue(all(d < 5.0 for d in lat1))

        self.server.push_ws_command(self.agent.device_id, "UNLOCK_NOW")
        self.server.push_ws_command(self.agent.device_id, "ADD_15_MIN")
        lat2 = self.agent.consume_ws_commands(self.server)
        self.assertFalse(self.agent.is_locked)
        self.assertEqual(self.agent.extra_minutes_granted, 15)
        self.assertTrue(all(d < 5.0 for d in lat2))

    def test_scenario_4_offline_cache_and_idempotent_event_sync(self) -> None:
        code = self.server.create_enroll_code("child_01")
        enrolled = self.server.enroll_device(code, "fp-win11-01")
        self.agent.device_id = enrolled["device_id"]
        self.agent.access_token = enrolled["access_token"]
        self.server.publish_policy("child_01", {"policy_id": "pol_01", "daily_quota_weekday_min": 90})
        self.agent.sync_policy_if_needed(self.server)

        # Mất mạng: Agent vẫn giữ cached_policy và đệm sự kiện vào hàng đợi cục bộ
        self.server.online = False
        with self.assertRaises(ConnectionError):
            self.agent.sync_policy_if_needed(self.server)
        self.assertEqual(self.agent.cached_policy["daily_quota_weekday_min"], 90)

        self.agent.local_event_queue.append(
            {
                "idempotency_key": "evt-offline-001",
                "ts": "2026-12-05T10:15:00Z",
                "device_id": self.agent.device_id,
                "child_id": "child_01",
                "type": "blocked_domain",
                "subject": "example-game.test",
                "duration_sec": 0,
                "policy_id": "pol_01",
            }
        )

        # Có mạng trở lại: gửi 2 lần cùng idempotency_key -> Server chỉ lưu 1 bản ghi
        self.server.online = True
        first = self.agent.flush_events(self.server, clear_after=False)
        second = self.agent.flush_events(self.server, clear_after=True)
        self.assertEqual(first, {"inserted": 1, "duplicates": 0})
        self.assertEqual(second, {"inserted": 0, "duplicates": 1})
        self.assertEqual(len(self.server.events), 1)

    def test_scenario_5_full_data_wipe_server_and_agent_cache(self) -> None:
        code = self.server.create_enroll_code("child_01")
        enrolled = self.server.enroll_device(code, "fp-win11-01")
        self.agent.device_id = enrolled["device_id"]
        self.agent.access_token = enrolled["access_token"]
        self.server.publish_policy("child_01", {"policy_id": "pol_01", "daily_quota_weekday_min": 90})
        self.agent.sync_policy_if_needed(self.server)

        ev = {
            "idempotency_key": "evt-wipe-001",
            "ts": "2026-12-05T10:20:00Z",
            "device_id": self.agent.device_id,
            "child_id": "child_01",
            "type": "app_start",
            "subject": "scratch.exe",
            "duration_sec": 300,
            "policy_id": "pol_01",
        }
        self.server.ingest_events([ev])
        self.agent.local_event_queue.append(ev)

        # Phụ huynh bấm "Xóa toàn bộ dữ liệu của con tôi"
        wipe_res = self.server.wipe_all_child_data("child_01")
        self.assertIn(self.agent.device_id, wipe_res["wiped_devices"])
        self.assertEqual(len(self.server.events), 0)

        # Agent nhận WIPE_LOCAL_DATA qua WebSocket và xóa sạch cache cục bộ
        self.agent.consume_ws_commands(self.server)
        self.assertEqual(len(self.agent.local_event_queue), 0)
        self.assertIsNone(self.agent.cached_policy)


if __name__ == "__main__":
    unittest.main()
