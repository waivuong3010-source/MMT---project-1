"""Unit tests cho agent.src.local_store."""

from pathlib import Path
import sys

import pytest

AGENT_DIR = Path(__file__).resolve().parents[2] / "agent"
if str(AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(AGENT_DIR))

from src.local_store import LocalStore  # noqa: E402


@pytest.fixture()
def store(tmp_path: Path):
    s = LocalStore(tmp_path / "test_agent.db")
    yield s
    s.close()


def test_device_state_crud(store: LocalStore) -> None:
    assert store.get_state("device_id") is None
    store.set_state("device_id", "dev_01")
    store.set_state("device_id", "dev_02")
    assert store.get_state("device_id") == "dev_02"
    store.delete_state("device_id")
    assert store.get_state("device_id") is None


def test_policy_cache_overwrite(store: LocalStore) -> None:
    assert store.get_policy() is None
    assert store.get_policy_version() == 0

    store.save_policy({"policy_id": "pol_01", "policy_version": 1, "daily_quota_weekday_min": 90})
    store.save_policy({"policy_id": "pol_01", "policy_version": 2, "daily_quota_weekday_min": 60})

    cached = store.get_policy()
    assert cached is not None
    assert cached["policy_version"] == 2
    assert cached["daily_quota_weekday_min"] == 60
    assert store.get_policy_version() == 2


def test_event_queue_idempotency_and_mark_sent(store: LocalStore) -> None:
    ev = {
        "idempotency_key": "key-123",
        "ts": "2026-12-10T05:00:00Z",
        "device_id": "dev_01",
        "child_id": "child_01",
        "type": "blocked_domain",
        "subject": "example-game.com",
        "duration_sec": 0,
        "policy_id": "pol_01",
    }
    assert store.enqueue_event(ev) is True
    # Gửi trùng idempotency_key phải bị bỏ qua
    assert store.enqueue_event(ev) is False

    pending = store.get_pending_events()
    assert len(pending) == 1
    assert pending[0]["subject"] == "example-game.com"

    updated = store.mark_events_sent(["key-123"])
    assert updated == 1
    assert store.get_pending_events() == []


def test_event_queue_rejects_invalid_type(store: LocalStore) -> None:
    with pytest.raises(ValueError):
        store.enqueue_event({
            "device_id": "dev_01",
            "child_id": "child_01",
            "type": "keylogger_dump",
            "subject": "notepad.exe",
            "policy_id": "pol_01",
        })


def test_wipe_all_clears_everything(store: LocalStore) -> None:
    store.set_state("access_token", "secret")
    store.save_policy({"policy_id": "pol_01", "policy_version": 1})
    store.enqueue_event({
        "idempotency_key": "k1",
        "device_id": "dev_01",
        "child_id": "child_01",
        "type": "app_start",
        "subject": "chrome.exe",
        "policy_id": "pol_01",
    })

    store.wipe_all()
    assert store.get_state("access_token") is None
    assert store.get_policy() is None
    assert store.get_pending_events() == []
