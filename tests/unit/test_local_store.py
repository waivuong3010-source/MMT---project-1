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
    assert store.get_recent_audit_logs() == []


def test_local_audit_and_today_transparency_summary(store: LocalStore) -> None:
    from datetime import datetime, timedelta, timezone

    now = datetime.now(timezone.utc)
    store.add_audit_log("Ba/Mẹ", "Đổi hạn mức 60 -> 90 phút")
    store.enqueue_event({
        "idempotency_key": "app-1",
        "ts": now.isoformat(),
        "device_id": "dev_01",
        "child_id": "child_01",
        "type": "app_stop",
        "subject": "scratch.exe",
        "duration_sec": 600,
        "policy_id": "pol_01",
    })
    store.enqueue_event({
        "idempotency_key": "dom-1",
        "ts": now.isoformat(),
        "device_id": "dev_01",
        "child_id": "child_01",
        "type": "blocked_domain",
        "subject": "example-game.com",
        "duration_sec": 0,
        "policy_id": "pol_01",
    })
    # Sự kiện đã đồng bộ từ 100 ngày trước -> bị purge_old_sent_events(90) xóa
    old_ts = (now - timedelta(days=100)).isoformat()
    store.enqueue_event({
        "idempotency_key": "old-sent-1",
        "ts": old_ts,
        "device_id": "dev_01",
        "child_id": "child_01",
        "type": "domain_query",
        "subject": "olm.vn",
        "duration_sec": 0,
        "policy_id": "pol_01",
    })
    store.mark_events_sent(["old-sent-1"])
    assert store.purge_old_sent_events(90) == 1

    summary = store.get_today_transparency_summary(now - timedelta(hours=1))
    assert summary["blocked_count"] == 1
    assert summary["top_apps"] == [{"subject": "scratch.exe", "minutes": 10}]
    assert summary["top_domains"] == [{"subject": "example-game.com", "count": 1}]
    assert len(summary["audit_logs"]) == 1
