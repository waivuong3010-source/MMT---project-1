"""Theo dõi thời gian sử dụng máy tính thực tế và chống gian lận đồng hồ."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
import os
import sys
import time

from src.local_store import LocalStore
from src.policy_enforcer import PolicyEnforcer

IDLE_THRESHOLD_SEC = 300.0  # > 5 phút không thao tác thì không tính giờ
CLOCK_SKEW_THRESHOLD_SEC = 120.0  # Lệch > 2 phút so với server -> cảnh báo M6
GRACE_PERIOD_SEC = 60.0
EYE_BREAK_INTERVAL_SEC = 20 * 60.0  # Quy tắc nghỉ mắt 20-20-20 (F3 CÓ THÌ TỐT)
WARNING_THRESHOLDS_MIN = (10, 5, 1)


def get_windows_idle_seconds() -> float:
    """Lấy số giây người dùng không thao tác chuột/bàn phím trên Windows."""
    if sys.platform != "win32":
        return 0.0
    try:
        import ctypes

        class LASTINPUTINFO(ctypes.Structure):
            _fields_ = [("cbSize", ctypes.c_uint), ("dwTime", ctypes.c_uint)]

        lii = LASTINPUTINFO()
        lii.cbSize = ctypes.sizeof(LASTINPUTINFO)
        if ctypes.windll.user32.GetLastInputInfo(ctypes.byref(lii)):
            now_ms = ctypes.windll.kernel32.GetTickCount64() & 0xFFFFFFFF
            millis = (now_ms - lii.dwTime) & 0xFFFFFFFF
            return max(0.0, millis / 1000.0)
    except Exception:
        pass
    return 0.0


def is_windows_session_locked() -> bool:
    """Kiểm tra máy tính Windows có đang khóa màn hình (Win+L) hoặc ngắt kết nối phiên."""
    if sys.platform != "win32":
        return False
    try:
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.windll.kernel32
        wtsapi32 = ctypes.windll.wtsapi32
        user32 = ctypes.windll.user32

        active_sid = kernel32.WTSGetActiveConsoleSessionId()
        if active_sid == 0xFFFFFFFF:
            return True

        buf = ctypes.c_void_p()
        bytes_ret = wintypes.DWORD()
        if wtsapi32.WTSQuerySessionInformationW(0, active_sid, 8, ctypes.byref(buf), ctypes.byref(bytes_ret)):
            try:
                connect_state = ctypes.cast(buf, ctypes.POINTER(ctypes.c_int)).contents.value
                if connect_state != 0:  # 0 == WTSActive
                    return True
            finally:
                wtsapi32.WTSFreeMemory(buf)

        cur_sid = wintypes.DWORD()
        if kernel32.ProcessIdToSessionId(os.getpid(), ctypes.byref(cur_sid)) and cur_sid.value != 0:
            desk = user32.OpenInputDesktop(0, False, 0x0001)
            if not desk:
                return True
            user32.CloseDesktop(desk)
    except Exception:
        pass
    return False


def lock_windows_workstation() -> bool:
    """Khóa màn hình phiên người dùng Windows (vẫn cho phép cuộc gọi khẩn cấp OS - NT6)."""
    if sys.platform != "win32":
        return False
    try:
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.windll.kernel32
        cur_sid = wintypes.DWORD()
        if kernel32.ProcessIdToSessionId(os.getpid(), ctypes.byref(cur_sid)) and cur_sid.value != 0:
            return bool(ctypes.windll.user32.LockWorkStation())

        # Trong Session 0 (LocalSystem Service), ngắt phiên console hoặc chạy tsdiscon sẽ đưa về màn hình khóa
        active_sid = kernel32.WTSGetActiveConsoleSessionId()
        if active_sid != 0xFFFFFFFF:
            return bool(ctypes.windll.wtsapi32.WTSDisconnectSession(0, active_sid, False))
    except Exception:
        pass
    return False


@dataclass
class ScreenTimeStatus:
    used_seconds: float
    quota_seconds: float
    remaining_seconds: float
    should_lock: bool
    lock_reason: str
    grace_remaining_seconds: float
    clock_tampered: bool
    parent_paused: bool = False
    parent_pause_until: str | None = None
    reward_bonus_minutes: int = 0


class ScreenTimeTracker:
    """Bộ đếm thời gian sử dụng dùng monotonic clock và đối chiếu giờ server (M6)."""

    def __init__(
        self,
        store: LocalStore,
        enforcer: PolicyEnforcer,
        clock_fn: Callable[[], float] = time.monotonic,
        wall_clock_fn: Callable[[], float] = time.time,
        idle_fn: Callable[[], float] = get_windows_idle_seconds,
        eye_break_interval_sec: float = EYE_BREAK_INTERVAL_SEC,
    ) -> None:
        self._store = store
        self._enforcer = enforcer
        self._clock_fn = clock_fn
        self._wall_clock_fn = wall_clock_fn
        self._idle_fn = idle_fn
        self._eye_break_interval_sec = max(1.0, float(eye_break_interval_sec))

        self._clock_offset_sec: float = 0.0
        self._clock_tampered: bool = False
        self._last_tick: float | None = None
        self._used_seconds: float = float(store.get_state("used_seconds_today", "0") or 0.0)
        self._bonus_seconds: float = float(store.get_state("bonus_seconds_today", "0") or 0.0)
        self._last_reward_bonus_min: int = 0
        self._current_date: str = store.get_state("usage_date") or self._local_date_str()
        self._sent_warnings: set[int] = set()
        self._grace_start_monotonic: float | None = None
        self._force_locked: bool = False
        self._active_since_eye_break_sec: float = 0.0
        self._eye_break_due: bool = False

        raw_groups = store.get_json_state("app_group_used_seconds", {})
        self._group_used_seconds: dict[str, float] = (
            {str(k): max(0.0, float(v)) for k, v in raw_groups.items()}
            if isinstance(raw_groups, dict)
            else {}
        )
        self._group_sent_warnings: dict[str, set[int]] = {}
        self._pending_group_warnings: list[dict[str, Any]] = []

    @property
    def current_date(self) -> str:
        return self._current_date

    @property
    def clock_tampered(self) -> bool:
        return self._clock_tampered

    def effective_utc_dt(self) -> datetime:
        """Thời điểm UTC đã hiệu chỉnh theo server_utc_ts (chống lùi đồng hồ)."""
        ts = self._wall_clock_fn() + self._clock_offset_sec
        return datetime.fromtimestamp(ts, tz=timezone.utc)

    def _effective_local_dt(self) -> datetime:
        return self.effective_utc_dt().astimezone()

    def _local_date_str(self) -> str:
        return self._effective_local_dt().strftime("%Y-%m-%d")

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

    def reset_for_wipe(self) -> None:
        """Đặt lại trạng thái bộ đếm trong bộ nhớ khi nhận lệnh WIPE_LOCAL_DATA."""
        self._used_seconds = 0.0
        self._bonus_seconds = 0.0
        self._sent_warnings.clear()
        self._group_used_seconds.clear()
        self._group_sent_warnings.clear()
        self._pending_group_warnings.clear()
        self._grace_start_monotonic = None
        self._force_locked = False
        self._last_reward_bonus_min = 0
        self._active_since_eye_break_sec = 0.0
        self._eye_break_due = False
        self._last_tick = self._clock_fn()

    def pop_eye_break_reminder(self) -> bool:
        """Trả về True một lần khi đến mốc nhắc nghỉ mắt 20-20-20 (F3)."""
        if self._eye_break_due:
            self._eye_break_due = False
            return True
        return False

    def _find_group_cfg(self, group_id: str | None) -> dict[str, Any] | None:
        if not group_id:
            return None
        for grp in self._enforcer.get_app_group_budgets():
            if grp.get("group_id") == group_id:
                return grp
        return None

    def get_group_usage_seconds(self) -> dict[str, int]:
        """Trả về số giây đã dùng hôm nay của từng nhóm ứng dụng độc lập."""
        return {k: int(round(v)) for k, v in self._group_used_seconds.items()}

    def get_group_statuses(self) -> list[dict[str, Any]]:
        """Trả về trạng thái chi tiết từng bộ đếm nhóm ứng dụng (F1 NÊN CÓ)."""
        statuses: list[dict[str, Any]] = []
        for grp in self._enforcer.get_app_group_budgets():
            gid = str(grp.get("group_id", ""))
            if not gid:
                continue
            used_sec = float(self._group_used_seconds.get(gid, 0.0))
            raw_lim = grp.get("daily_limit_min")
            limit_sec = float(raw_lim) * 60.0 if raw_lim is not None else None
            remaining_sec = None if limit_sec is None else max(0.0, limit_sec - used_sec)
            statuses.append(
                {
                    "group_id": gid,
                    "label": str(grp.get("label", gid)),
                    "used_seconds": used_sec,
                    "used_minutes": int(round(used_sec / 60.0)),
                    "limit_minutes": int(raw_lim) if raw_lim is not None else None,
                    "limit_seconds": limit_sec,
                    "remaining_seconds": remaining_sec,
                    "exhausted": bool(limit_sec is not None and used_sec >= limit_sec),
                    "exempt_from_daily_quota": bool(grp.get("exempt_from_daily_quota", False)),
                }
            )
        return statuses

    def exhausted_app_groups(self) -> dict[str, dict[str, Any]]:
        """Trả về các nhóm ứng dụng đã hết ngân sách trong ngày."""
        return {st["group_id"]: st for st in self.get_group_statuses() if st["exhausted"]}

    def pop_group_warnings(self) -> list[dict[str, Any]]:
        items = list(self._pending_group_warnings)
        self._pending_group_warnings.clear()
        return items

    def tick(
        self,
        is_session_locked: bool = False,
        external_idle_seconds: float | None = None,
        offline_force_lock_reason: str = "",
        active_app_group: str | None = None,
    ) -> tuple[ScreenTimeStatus, list[int]]:
        """Cập nhật bộ đếm theo monotonic clock. Trả về (trạng thái, danh sách mốc cảnh báo mới)."""
        now_mono = self._clock_fn()
        today = self._local_date_str()
        if today != self._current_date:
            self._current_date = today
            self._used_seconds = 0.0
            self._bonus_seconds = 0.0
            self._last_reward_bonus_min = 0
            self._sent_warnings.clear()
            self._group_used_seconds.clear()
            self._group_sent_warnings.clear()
            self._pending_group_warnings.clear()
            self._grace_start_monotonic = None
            self._active_since_eye_break_sec = 0.0
            self._eye_break_due = False
            self._store.set_state("usage_date", today)
            self._store.set_state("used_seconds_today", "0")
            self._store.set_state("bonus_seconds_today", "0")
            self._store.set_json_state("app_group_used_seconds", {})

        paused, pause_until = self._enforcer.is_parent_paused(self.effective_utc_dt())

        reward_bonus_min = self._enforcer.get_reward_bonus_minutes(today)
        if reward_bonus_min > self._last_reward_bonus_min:
            self._grace_start_monotonic = None
            self._sent_warnings.clear()
        self._last_reward_bonus_min = reward_bonus_min

        if self._last_tick is not None:
            elapsed = max(0.0, now_mono - self._last_tick)
            idle_sec = external_idle_seconds if external_idle_seconds is not None else self._idle_fn()
            if paused or is_session_locked or idle_sec > IDLE_THRESHOLD_SEC:
                # Nghỉ tay / khóa máy / tạm nghỉ: mắt đã được nghỉ -> đặt lại bộ đếm 20-20-20
                self._active_since_eye_break_sec = 0.0
            else:
                if self._enforcer.is_eye_break_enabled():
                    self._active_since_eye_break_sec += elapsed
                    if self._active_since_eye_break_sec >= self._eye_break_interval_sec:
                        self._active_since_eye_break_sec = 0.0
                        self._eye_break_due = True
                group_cfg = self._find_group_cfg(active_app_group)
                if active_app_group and group_cfg is not None:
                    self._group_used_seconds[active_app_group] = (
                        self._group_used_seconds.get(active_app_group, 0.0) + elapsed
                    )
                    self._store.set_json_state(
                        "app_group_used_seconds",
                        {k: round(v, 2) for k, v in self._group_used_seconds.items()},
                    )
                if not (group_cfg is not None and group_cfg.get("exempt_from_daily_quota")):
                    self._used_seconds += elapsed
                    self._store.set_state("used_seconds_today", f"{self._used_seconds:.2f}")
        self._last_tick = now_mono

        # Kiểm tra cảnh báo 10/5/1 phút cho từng nhóm có giới hạn
        if not paused:
            for st in self.get_group_statuses():
                rem_sec = st["remaining_seconds"]
                if rem_sec is None:
                    continue
                gid = st["group_id"]
                sent = self._group_sent_warnings.setdefault(gid, set())
                rem_min = rem_sec / 60.0
                for threshold in WARNING_THRESHOLDS_MIN:
                    if 0 < rem_min <= threshold and threshold not in sent:
                        sent.add(threshold)
                        self._pending_group_warnings.append(
                            {
                                "group_id": gid,
                                "label": st["label"],
                                "threshold_min": threshold,
                            }
                        )

        now_local = self._effective_local_dt()
        quota_min = self._enforcer.get_daily_quota_minutes(now_local)
        quota_sec = quota_min * 60.0 + self._bonus_seconds + reward_bonus_min * 60.0
        remaining_sec = max(0.0, quota_sec - self._used_seconds)

        new_warnings: list[int] = []
        if not paused:
            remaining_min = remaining_sec / 60.0
            for threshold in WARNING_THRESHOLDS_MIN:
                if 0 < remaining_min <= threshold and threshold not in self._sent_warnings:
                    self._sent_warnings.add(threshold)
                    new_warnings.append(threshold)

        within_schedule = self._enforcer.is_within_schedule(now_local)
        should_lock = False
        lock_reason = ""
        grace_remaining = 0.0

        if self._force_locked:
            should_lock = True
            lock_reason = "Phụ huynh đã khóa thiết bị từ xa."
        elif paused:
            self._grace_start_monotonic = None
            should_lock = False
            lock_reason = ""
        elif offline_force_lock_reason:
            should_lock = True
            lock_reason = offline_force_lock_reason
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
                parent_paused=paused,
                parent_pause_until=pause_until,
                reward_bonus_minutes=reward_bonus_min,
            ),
            new_warnings,
        )
