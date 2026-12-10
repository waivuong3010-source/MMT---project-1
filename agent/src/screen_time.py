"""Theo dõi thời gian sử dụng máy tính thực tế và chống gian lận đồng hồ."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
import time

from src.local_store import LocalStore
from src.policy_enforcer import PolicyEnforcer

IDLE_THRESHOLD_SEC = 300.0  # > 5 phút không thao tác thì không tính giờ
CLOCK_SKEW_THRESHOLD_SEC = 120.0  # Lệch > 2 phút so với server -> cảnh báo M6
GRACE_PERIOD_SEC = 60.0
WARNING_THRESHOLDS_MIN = (10, 5, 1)


def get_windows_idle_seconds() -> float:
    """Lấy số giây người dùng không thao tác chuột/bàn phím trên Windows."""
    try:
        import ctypes

        class LASTINPUTINFO(ctypes.Structure):
            _fields_ = [("cbSize", ctypes.c_uint), ("dwTime", ctypes.c_uint)]

        lii = LASTINPUTINFO()
        lii.cbSize = ctypes.sizeof(LASTINPUTINFO)
        if ctypes.windll.user32.GetLastInputInfo(ctypes.byref(lii)):
            millis = ctypes.windll.kernel32.GetTickCount() - lii.dwTime
            return max(0.0, millis / 1000.0)
    except Exception:
        pass
    return 0.0


@dataclass
class ScreenTimeStatus:
    used_seconds: float
    quota_seconds: float
    remaining_seconds: float
    should_lock: bool
    lock_reason: str
    grace_remaining_seconds: float
    clock_tampered: bool


class ScreenTimeTracker:
    """Bộ đếm thời gian sử dụng dùng monotonic clock và đối chiếu giờ server (M6)."""

    def __init__(
        self,
        store: LocalStore,
        enforcer: PolicyEnforcer,
        clock_fn: Callable[[], float] = time.monotonic,
        wall_clock_fn: Callable[[], float] = time.time,
        idle_fn: Callable[[], float] = get_windows_idle_seconds,
    ) -> None:
        self._store = store
        self._enforcer = enforcer
        self._clock_fn = clock_fn
        self._wall_clock_fn = wall_clock_fn
        self._idle_fn = idle_fn

        self._clock_offset_sec: float = 0.0
        self._clock_tampered: bool = False
        self._last_tick: float | None = None
        self._used_seconds: float = float(store.get_state("used_seconds_today", "0") or 0.0)
        self._bonus_seconds: float = float(store.get_state("bonus_seconds_today", "0") or 0.0)
        self._current_date: str = store.get_state("usage_date") or self._utc_date_str()
        self._sent_warnings: set[int] = set()
        self._grace_start_monotonic: float | None = None
        self._force_locked: bool = False

    def _utc_date_str(self) -> str:
        ts = self._wall_clock_fn() + self._clock_offset_sec
        return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d")

    def _effective_utc_dt(self) -> datetime:
        ts = self._wall_clock_fn() + self._clock_offset_sec
        return datetime.fromtimestamp(ts, tz=timezone.utc)

    def sync_server_time(self, server_utc_ts: float) -> bool:
        """Đối chiếu đồng hồ cục bộ với server_utc_ts (M6). Trả về True nếu phát hiện lệch lớn."""
        local_ts = self._wall_clock_fn()
        skew = server_utc_ts - local_ts
        self._clock_offset_sec = skew
        self._clock_tampered = abs(skew) > CLOCK_SKEW_THRESHOLD_SEC
        return self._clock_tampered

    def add_bonus_minutes(self, minutes: int) -> None:
        """Cộng thêm phút khi phụ huynh duyệt xin thêm giờ hoặc gửi ADD_15_MIN."""
        self._bonus_seconds += max(0, minutes) * 60.0
        self._grace_start_monotonic = None
        self._force_locked = False
        self._sent_warnings.clear()
        self._store.set_state("bonus_seconds_today", str(self._bonus_seconds))

    def set_force_locked(self, locked: bool) -> None:
        self._force_locked = locked

    def tick(self, is_session_locked: bool = False) -> tuple[ScreenTimeStatus, list[int]]:
        """Cập nhật bộ đếm theo monotonic clock. Trả về (trạng thái, danh sách mốc cảnh báo mới)."""
        now_mono = self._clock_fn()
        today = self._utc_date_str()
        if today != self._current_date:
            self._current_date = today
            self._used_seconds = 0.0
            self._bonus_seconds = 0.0
            self._sent_warnings.clear()
            self._grace_start_monotonic = None
            self._store.set_state("usage_date", today)
            self._store.set_state("used_seconds_today", "0")
            self._store.set_state("bonus_seconds_today", "0")

        if self._last_tick is not None:
            elapsed = max(0.0, now_mono - self._last_tick)
            idle_sec = self._idle_fn()
            if not is_session_locked and idle_sec <= IDLE_THRESHOLD_SEC:
                self._used_seconds += elapsed
                self._store.set_state("used_seconds_today", f"{self._used_seconds:.2f}")
        self._last_tick = now_mono

        now_dt = self._effective_utc_dt()
        quota_min = self._enforcer.get_daily_quota_minutes(now_dt)
        quota_sec = quota_min * 60.0 + self._bonus_seconds
        remaining_sec = max(0.0, quota_sec - self._used_seconds)

        new_warnings: list[int] = []
        remaining_min = remaining_sec / 60.0
        for threshold in WARNING_THRESHOLDS_MIN:
            if 0 < remaining_min <= threshold and threshold not in self._sent_warnings:
                self._sent_warnings.add(threshold)
                new_warnings.append(threshold)

        within_schedule = self._enforcer.is_within_schedule(now_dt.astimezone())
        should_lock = False
        lock_reason = ""
        grace_remaining = 0.0

        if self._force_locked:
            should_lock = True
            lock_reason = "Phụ huynh đã khóa thiết bị từ xa."
        elif not within_schedule:
            should_lock = True
            lock_reason = "Ngoài khung giờ được phép sử dụng theo lịch tuần."
        elif remaining_sec <= 0.0:
            if self._grace_start_monotonic is None:
                self._grace_start_monotonic = now_mono
            grace_elapsed = now_mono - self._grace_start_monotonic
            if grace_elapsed < GRACE_PERIOD_SEC:
                grace_remaining = GRACE_PERIOD_SEC - grace_elapsed
            else:
                should_lock = True
                lock_reason = "Đã hết thời gian sử dụng trong ngày."

        return (
            ScreenTimeStatus(
                used_seconds=self._used_seconds,
                quota_seconds=quota_sec,
                remaining_seconds=remaining_sec,
                should_lock=should_lock,
                lock_reason=lock_reason,
                grace_remaining_seconds=grace_remaining,
                clock_tampered=self._clock_tampered,
            ),
            new_warnings,
        )
