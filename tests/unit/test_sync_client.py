"""Unit tests cho agent.src.sync_client."""

import hashlib
from pathlib import Path
import sys

import httpx

AGENT_DIR = Path(__file__).resolve().parents[2] / "agent"
if str(AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(AGENT_DIR))

from src.local_store import LocalStore  # noqa: E402
from src.policy_enforcer import PolicyEnforcer, compute_policy_hmac  # noqa: E402
from src.sync_client import SyncClient, verify_cert_sha256_pin  # noqa: E402

SECRET = "test-secret"


def test_verify_cert_sha256_pin() -> None:
    fake_der = b"fake-x509-der-certificate-bytes"
    expected_hex = hashlib.sha256(fake_der).hexdigest()
    assert verify_cert_sha256_pin(fake_der, expected_hex) is True
    assert verify_cert_sha256_pin(fake_der, "0" * 64) is False


def test_enroll_heartbeat_policy_sync_and_flush_events(tmp_path: Path) -> None:
    signed_policy = {
        "policy_id": "pol_01",
        "policy_version": 2,
        "child_id": "child_01",
        "daily_quota_weekday_min": 90,
        "offline_grace_days": 3,
        "offline_fallback": "fail-open",
    }
    signed_policy["signature_hmac"] = compute_policy_hmac(signed_policy, SECRET)
    received_batches: list[list[dict]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/enroll":
            return httpx.Response(
                200,
                json={
                    "device_id": "dev_01",
                    "child_id": "child_01",
                    "access_token": "tok_access",
                    "refresh_token": "tok_refresh",
                },
            )
        if request.url.path == "/heartbeat":
            return httpx.Response(
                200,
                json={
                    "latest_policy_version": 2,
                    "server_utc_ts": 1765340000.0,
                    "pending_commands": [],
                },
            )
        if request.url.path == "/policy":
            return httpx.Response(200, json=signed_policy)
        if request.url.path == "/events":
            import json

            body = json.loads(request.content.decode("utf-8"))
            received_batches.append(body["events"])
            return httpx.Response(202, json={"accepted": len(body["events"])})
        return httpx.Response(404)

    store = LocalStore(tmp_path / "sync.db")
    enforcer = PolicyEnforcer(store, SECRET)
    mock_http = httpx.Client(base_url="https://localhost:8443", transport=httpx.MockTransport(handler))
    client = SyncClient("https://localhost:8443", store, enforcer, http_client=mock_http)

    # 1. Enroll
    res = client.enroll("ABCD1234", "fp-win11-01")
    assert res["device_id"] == "dev_01"
    assert store.get_state("access_token") == "tok_access"

    # 2. Heartbeat phát hiện version 2 > 0 -> tự gọi GET /policy và lưu cache
    hb = client.heartbeat(used_seconds_today=120, is_locked=False)
    assert hb["latest_policy_version"] == 2
    assert store.get_policy_version() == 2

    # 3. Enqueue event offline rồi flush lên server
    store.enqueue_event({
        "idempotency_key": "ev-001",
        "device_id": "dev_01",
        "child_id": "child_01",
        "type": "blocked_domain",
        "subject": "example-game.com",
        "duration_sec": 0,
        "policy_id": "pol_01",
    })
    sent_count = client.flush_events()
    assert sent_count == 1
    assert len(received_batches) == 1
    assert store.get_pending_events() == []

    mock_http.close()
    store.close()
