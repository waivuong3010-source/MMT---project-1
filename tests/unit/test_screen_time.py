"""Unit tests cho agent.src.screen_time."""

from pathlib import Path
import sys

import pytest

AGENT_DIR = Path(__file__).resolve().parents[2] / "agent"
if str(AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(AGENT_DIR))

from src.local_store import LocalStore  # noqa: E402
from src.policy_enforcer import PolicyEnforcer, compute_policy_hmac  # noqa: E402
from src.screen_time import ScreenTimeTracker  # noqa: E402

SECRET = "test-secret"


class FakeClock:
    def __init__(self, mono: float = 1000.0, wall: float = 1765340000.0) -> None:
        self.mono = mono
        self.wall = wall

    def get_mono(self) -> float:
        return self.mono

    def get_wall(self) -> float:
        return self.wall


@pytest.fixture()
def tracker_env(tmp_path: Path):
    store = LocalStore(tmp_path / "st.db")
    enforcer = PolicyEnforcer(store, SECRET)
    pol = {
        "policy_id": "pol_01",
        "policy_version": 1,
        "daily_quota_weekday_min": 20,
        "daily_quota_weekend_min": 20,
        "schedule_matrix_7x48": [[1] * 48 for _ in range(7)],
    }
    pol["signature_hmac"] = compute_policy_hmac(pol, SECRET)
    enforcer.apply_policy(pol)
    clock = FakeClock()
    idle_val = {"sec": 0.0}
    tracker = ScreenTimeTracker(
        store,
        enforcer,
        clock_fn=clock.get_mono,
        wall_clock_fn=clock.get_wall,
        idle_fn=lambda: idle_val["sec"],
    )
    yield tracker, clock, idle_val
    store.close()


def test_screen_time_skips_idle_and_locked(tracker_env) -> None:
    tracker, clock, idle_val = tracker_env
    tracker.tick()

    # 60s hoạt động bình thường -> cộng 60s
    clock.mono += 60.0
    status, _ = tracker.tick(is_session_locked=False)
    assert status.used_seconds == pytest.approx(60.0)

    # 120s nhưng máy đang khóa -> không cộng
    clock.mono += 120.0
    status, _ = tracker.tick(is_session_locked=True)
    assert status.used_seconds == pytest.approx(60.0)

    # 120s nhưng idle > 5 phút (301s) -> không cộng
    idle_val["sec"] = 301.0
    clock.mono += 120.0
    status, _ = tracker.tick(is_session_locked=False)
    assert status.used_seconds == pytest.approx(60.0)


def test_screen_time_warnings_and_grace_period(tracker_env) -> None:
    tracker, clock, _ = tracker_env
    tracker.tick()

    # Còn 9 phút (< 10 phút) -> phát cảnh báo mốc 10
    clock.mono += 11 * 60.0
    status, warnings = tracker.tick()
    assert 10 in warnings
    assert status.should_lock is False

    # Hết 20 phút -> vào ân hạn 60s, chưa khóa ngay
    clock.mono += 9 * 60.0
    status, _ = tracker.tick()
    assert status.remaining_seconds == 0.0
    assert status.should_lock is False
    assert status.grace_remaining_seconds == pytest.approx(60.0)

    # Sau 65s ân hạn -> khóa phiên
    clock.mono += 65.0
    status, _ = tracker.tick()
    assert status.should_lock is True


def test_monotonic_clock_resists_system_clock_tampering(tracker_env) -> None:
    tracker, clock, _ = tracker_env
    server_now = clock.wall
    tracker.tick()

    # Trẻ chỉnh đồng hồ Windows lùi lại 2 giờ (7200s)
    clock.wall -= 7200.0
    tampered = tracker.sync_server_time(server_now)
    assert tampered is True

    # Thời gian sử dụng vẫn đếm chuẩn theo monotonic clock
    clock.mono += 300.0
    status, _ = tracker.tick()
    assert status.used_seconds == pytest.approx(300.0)
    assert status.clock_tampered is True


def test_external_idle_and_offline_lock_and_reset_for_wipe(tracker_env) -> None:
    tracker, clock, _ = tracker_env
    tracker.tick()

    # external_idle_seconds > 300s -> không cộng thời gian
    clock.mono += 120.0
    status, _ = tracker.tick(external_idle_seconds=350.0)
    assert status.used_seconds == pytest.approx(0.0)

    # offline fail-closed ép khóa ngay
    status, _ = tracker.tick(offline_force_lock_reason="Quá hạn ngoại tuyến")
    assert status.should_lock is True
    assert "Quá hạn" in status.lock_reason

    tracker.reset_for_wipe()
    status, _ = tracker.tick()
    assert status.should_lock is False
    assert status.used_seconds == pytest.approx(0.0)


def test_independent_app_group_budgets_study_unlimited_and_games_45min(tmp_path: Path) -> None:
    store = LocalStore(tmp_path / "groups.db")
    enforcer = PolicyEnforcer(store, SECRET)
    pol = {
        "policy_id": "pol_groups",
        "policy_version": 1,
        "daily_quota_weekday_min": 90,
        "daily_quota_weekend_min": 120,
        "schedule_matrix_7x48": [[1] * 48 for _ in range(7)],
        "app_group_budgets": [
            {
                "group_id": "study",
                "label": "Học tập",
                "daily_limit_min": None,
                "exempt_from_daily_quota": True,
                "apps": [{"name": "scratch.exe", "sha256": ""}],
            },
            {
                "group_id": "games",
                "label": "Trò chơi",
                "daily_limit_min": 45,
                "exempt_from_daily_quota": False,
                "apps": [{"name": "game.exe", "sha256": ""}],
            },
        ],
    }
    pol["signature_hmac"] = compute_policy_hmac(pol, SECRET)
    assert enforcer.apply_policy(pol) is True

    clock = FakeClock()
    tracker = ScreenTimeTracker(
        store,
        enforcer,
        clock_fn=clock.get_mono,
        wall_clock_fn=clock.get_wall,
        idle_fn=lambda: 0.0,
    )
    tracker.tick(active_app_group="study")

    # Học 100 phút liên tục: bộ đếm Học tập = 6000s, miễn trừ hạn mức ngày chung (không khóa máy), Trò chơi = 0s
    clock.mono += 100 * 60.0
    status, _ = tracker.tick(active_app_group="study")
    assert status.should_lock is False
    assert status.used_seconds == pytest.approx(0.0)
    assert tracker.get_group_usage_seconds() == {"study": 6000}
    assert tracker.exhausted_app_groups() == {}

    # Chuyển sang chơi game 40 phút -> còn 5 phút, phát cảnh báo mốc 10 & 5 của nhóm Trò chơi
    clock.mono += 40 * 60.0
    status, _ = tracker.tick(active_app_group="games")
    assert tracker.get_group_usage_seconds() == {"study": 6000, "games": 2400}
    assert status.used_seconds == pytest.approx(2400.0)
    gw = tracker.pop_group_warnings()
    assert [w["threshold_min"] for w in gw] == [10, 5]
    assert tracker.exhausted_app_groups() == {}

    # Chơi thêm 5 phút (đủ 45 phút) -> nhóm Trò chơi cạn ngân sách, nhóm Học tập vẫn không giới hạn
    clock.mono += 5 * 60.0
    status, _ = tracker.tick(active_app_group="games")
    exhausted = tracker.exhausted_app_groups()
    assert set(exhausted.keys()) == {"games"}
    assert exhausted["games"]["used_minutes"] == 45
    assert exhausted["games"]["limit_minutes"] == 45
    assert status.should_lock is False  # Tổng 45p < 90p nên chỉ chặn nhóm Trò chơi, không khóa cả máy

    # Tải lại từ LocalStore phải giữ nguyên 2 bộ đếm độc lập
    reloaded = ScreenTimeTracker(
        store,
        enforcer,
        clock_fn=clock.get_mono,
        wall_clock_fn=clock.get_wall,
        idle_fn=lambda: 0.0,
    )
    assert reloaded.get_group_usage_seconds() == {"study": 6000, "games": 2700}
    store.close()
