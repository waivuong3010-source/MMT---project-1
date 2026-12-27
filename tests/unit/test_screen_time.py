"""Unit tests cho agent.src.screen_time."""

from pathlib import Path
import sys

import pytest

AGENT_DIR = Path(__file__).resolve().parents[2] / "agent"
if str(AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(AGENT_DIR))

from src.local_store import LocalStore  # noqa: E402
from src.policy_enforcer import PolicyEnforcer, compute_policy_hmac  # noqa: E402
from src.screen_time import (  # noqa: E402
    ScreenTimeTracker,
    _build_wtsinfoex_types,
    _parse_wts_info_ex_locked,
)
from src.service import AgentCoordinator  # noqa: E402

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


def test_wts_info_ex_session_flags_padding_and_win7_inversion() -> None:
    """Tránh lỗi đọc nhầm SessionState (0 = WTSActive) thay vì SessionFlags do padding sau Level trên x64."""
    import ctypes

    wts_info_ex_cls, wts_level1_cls = _build_wtsinfoex_types()
    session_flags_offset = wts_info_ex_cls.Data.offset + wts_level1_cls.SessionFlags.offset
    if sys.platform == "win32" and ctypes.sizeof(ctypes.c_void_p) == 8:
        assert wts_info_ex_cls.Data.offset == 8
        assert session_flags_offset == 16
        assert ctypes.sizeof(wts_info_ex_cls) == 232

    def _make_buf(level: int, session_id: int, session_state: int, session_flags: int):
        obj = wts_info_ex_cls()
        obj.Level = level
        obj.Data.WTSInfoExLevel1.SessionId = session_id
        obj.Data.WTSInfoExLevel1.SessionState = session_state
        obj.Data.WTSInfoExLevel1.SessionFlags = session_flags
        return obj

    # Win 10/11: SessionState=0 (WTSActive), SessionFlags=1 (UNLOCK) -> phải là False (không khóa!)
    unlocked = _make_buf(level=1, session_id=1, session_state=0, session_flags=1)
    assert _parse_wts_info_ex_locked(ctypes.addressof(unlocked), ctypes.sizeof(unlocked), 1, (10, 0)) is False

    # Win 10/11: SessionState=0 (WTSActive), SessionFlags=0 (LOCK) -> phải là True (đang khóa Win+L)
    locked = _make_buf(level=1, session_id=1, session_state=0, session_flags=0)
    assert _parse_wts_info_ex_locked(ctypes.addressof(locked), ctypes.sizeof(locked), 1, (10, 0)) is True

    # Win 10/11: WTS_SESSIONSTATE_UNKNOWN (-1) -> không giả định bị khóa
    unknown = _make_buf(level=1, session_id=1, session_state=0, session_flags=-1)
    assert _parse_wts_info_ex_locked(ctypes.addressof(unknown), ctypes.sizeof(unknown), 1, (10, 0)) is False

    # SessionState != 0 (vd. WTSDisconnected = 4) -> coi như đang khóa
    disconn = _make_buf(level=1, session_id=1, session_state=4, session_flags=1)
    assert _parse_wts_info_ex_locked(ctypes.addressof(disconn), ctypes.sizeof(disconn), 1, (10, 0)) is True

    # Sai SessionId / sai Level / buffer cụt -> bỏ qua an toàn (False)
    assert _parse_wts_info_ex_locked(ctypes.addressof(locked), ctypes.sizeof(locked), 2, (10, 0)) is False
    wrong_level = _make_buf(level=2, session_id=1, session_state=0, session_flags=0)
    assert _parse_wts_info_ex_locked(ctypes.addressof(wrong_level), ctypes.sizeof(wrong_level), 1, (10, 0)) is False
    assert _parse_wts_info_ex_locked(ctypes.addressof(locked), session_flags_offset, 1, (10, 0)) is False

    # Windows 7 / 2008 R2 (6.1): cờ 0/1 bị đảo ngược
    assert _parse_wts_info_ex_locked(ctypes.addressof(unlocked), ctypes.sizeof(unlocked), 1, (6, 1)) is True
    assert _parse_wts_info_ex_locked(ctypes.addressof(locked), ctypes.sizeof(locked), 1, (6, 1)) is False


def test_screen_time_full_10_5_1_countdown_sequence(tracker_env) -> None:
    """Đảm bảo phát đủ lần lượt các mốc cảnh báo 10 -> 5 -> 1 phút trước khi vào ân hạn 60s."""
    tracker, clock, _ = tracker_env
    tracker.tick()

    # Hạn mức 20p: dùng 10p -> còn 10p
    clock.mono += 10 * 60.0
    st10, w10 = tracker.tick(is_session_locked=False)
    assert st10.remaining_seconds == pytest.approx(600.0)
    assert w10 == [10]

    # Dùng thêm 5p -> còn 5p
    clock.mono += 5 * 60.0
    st5, w5 = tracker.tick(is_session_locked=False)
    assert st5.remaining_seconds == pytest.approx(300.0)
    assert w5 == [5]

    # Dùng thêm 4p -> còn 1p
    clock.mono += 4 * 60.0
    st1, w1 = tracker.tick(is_session_locked=False)
    assert st1.remaining_seconds == pytest.approx(60.0)
    assert w1 == [1]

    # Dùng thêm 1p -> hết giờ, vào ân hạn 60s
    clock.mono += 60.0
    stg, wg = tracker.tick(is_session_locked=False)
    assert stg.remaining_seconds == 0.0
    assert stg.grace_remaining_seconds == pytest.approx(60.0)
    assert stg.should_lock is False
    assert wg == []


def test_lock_now_triggers_os_lock_only_when_unlocked_and_enabled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Lệnh LOCK_NOW phải gọi lock_windows_workstation() khi phiên đang mở và enable_os_lock=True."""
    import src.service as service_mod

    store = LocalStore(tmp_path / "lock_now.db")
    enforcer = PolicyEnforcer(store, SECRET)
    pol = {
        "policy_id": "pol_lock",
        "policy_version": 1,
        "daily_quota_weekday_min": 90,
        "daily_quota_weekend_min": 90,
        "schedule_matrix_7x48": [[1] * 48 for _ in range(7)],
    }
    pol["signature_hmac"] = compute_policy_hmac(pol, SECRET)
    enforcer.apply_policy(pol)

    calls: list[str] = []
    locked_state = {"locked": True}
    monkeypatch.setattr(service_mod, "is_windows_session_locked", lambda: locked_state["locked"])
    monkeypatch.setattr(service_mod, "lock_windows_workstation", lambda: calls.append("lock") or True)

    coord = AgentCoordinator(
        store=store,
        enforcer=enforcer,
        ipc_port=0,
        enable_dns=False,
        enable_ws=False,
        enable_os_lock=True,
    )
    try:
        coord.handle_remote_command({"action": "LOCK_NOW"})
        # Khi is_windows_session_locked() trả True (bug cũ) -> KHÔNG gọi lock_windows_workstation()
        coord.step_once()
        assert calls == []

        # Khi is_windows_session_locked() trả False (phiên đang mở) -> PHẢI gọi lock_windows_workstation()
        locked_state["locked"] = False
        coord.step_once()
        assert calls == ["lock"]
    finally:
        store.close()


def test_coordinator_loads_persisted_usage_into_ipc_before_first_tick(tmp_path: Path) -> None:
    """Khi Agent khởi động lại, ipc_state phải mang ngay used_seconds_today đã lưu thay vì 0 ở heartbeat đầu."""
    from datetime import datetime

    store = LocalStore(tmp_path / "persist.db")
    enforcer = PolicyEnforcer(store, SECRET)
    pol = {
        "policy_id": "pol_p",
        "policy_version": 1,
        "daily_quota_weekday_min": 90,
        "daily_quota_weekend_min": 90,
        "schedule_matrix_7x48": [[1] * 48 for _ in range(7)],
    }
    pol["signature_hmac"] = compute_policy_hmac(pol, SECRET)
    enforcer.apply_policy(pol)
    store.set_state("usage_date", datetime.now().astimezone().strftime("%Y-%m-%d"))
    store.set_state("used_seconds_today", "1800.0")
    store.set_state("force_locked", "1")

    coord = AgentCoordinator(
        store=store,
        enforcer=enforcer,
        ipc_port=0,
        enable_dns=False,
        enable_ws=False,
    )
    try:
        assert coord.ipc_state.screen_status["used_seconds"] == pytest.approx(1800.0)
        assert coord.ipc_state.screen_status["remaining_seconds"] == pytest.approx(3600.0)
        assert coord.ipc_state.screen_status["should_lock"] is True
    finally:
        store.close()
