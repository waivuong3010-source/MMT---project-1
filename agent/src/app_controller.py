"""Kiểm soát ứng dụng theo tên tiến trình kèm SHA-256 (chống đổi tên .exe)."""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timezone
import hashlib
from pathlib import Path
import sys
import time
from typing import Any

import psutil

from src.local_store import LocalStore
from src.policy_enforcer import PolicyEnforcer


def get_foreground_app_identity() -> tuple[str | None, str | None]:
    """Lấy (tên tiến trình, đường dẫn exe) của cửa sổ đang tương tác (không lấy tiêu đề cửa sổ - NT2)."""
    if sys.platform != "win32":
        return None, None
    try:
        import ctypes
        from ctypes import wintypes

        user32 = ctypes.windll.user32
        user32.GetForegroundWindow.argtypes = []
        user32.GetForegroundWindow.restype = wintypes.HWND
        user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
        user32.GetWindowThreadProcessId.restype = wintypes.DWORD

        hwnd = user32.GetForegroundWindow()
        if not hwnd:
            return None, None
        pid = wintypes.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        if not pid.value:
            return None, None
        proc = psutil.Process(pid.value)
        name = proc.name()
        try:
            exe_path = proc.exe()
        except (psutil.AccessDenied, psutil.NoSuchProcess):
            exe_path = None
        return (name.strip().lower() if name else None), exe_path
    except Exception:
        return None, None


def get_foreground_app_name() -> str | None:
    """Lấy tên tiến trình cửa sổ đang tương tác trên Windows (không lấy tiêu đề cửa sổ - NT2)."""
    return get_foreground_app_identity()[0]


def compute_file_sha256(file_path: str | Path) -> str | None:
    """Tính mã băm SHA-256 của file thực thi."""
    try:
        path = Path(file_path)
        if not path.is_file():
            return None
        digest = hashlib.sha256()
        with path.open("rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return None


class AppController:
    """Quét tiến trình định kỳ, đối chiếu SHA-256 và chặn ứng dụng vi phạm (NT4)."""

    def __init__(
        self,
        store: LocalStore,
        enforcer: PolicyEnforcer,
        on_block: Callable[[str, str], None] | None = None,
        now_utc_fn: Callable[[], datetime] | None = None,
    ) -> None:
        self._store = store
        self._enforcer = enforcer
        self._on_block = on_block
        self._now_utc_fn = now_utc_fn
        # Cache hash theo (exe_path, mtime_ns, size) có giới hạn kích thước để giảm tải CPU/I/O
        self._hash_cache: dict[tuple[str, int, int], str] = {}

    def clear_cache(self) -> None:
        self._hash_cache.clear()

    def get_cached_sha256(self, exe_path: str | None) -> str | None:
        if not exe_path:
            return None
        try:
            stat = Path(exe_path).stat()
            cache_key = (exe_path, stat.st_mtime_ns, stat.st_size)
            if cache_key in self._hash_cache:
                return self._hash_cache[cache_key]
            sha = compute_file_sha256(exe_path)
            if sha:
                if len(self._hash_cache) >= 2048:
                    self._hash_cache.clear()
                self._hash_cache[cache_key] = sha
            return sha
        except OSError:
            return None

    def scan_and_enforce(
        self,
        process_iter_fn: Callable = psutil.process_iter,
        exhausted_groups: dict[str, dict[str, Any]] | None = None,
    ) -> list[tuple[int, str, str]]:
        """Quét tất cả tiến trình, kill tiến trình vi phạm hoặc hết ngân sách nhóm (F1/F2/NT4)."""
        blocked_hits: list[tuple[int, str, str]] = []
        policy = self._enforcer.current_policy
        if not policy:
            return blocked_hits

        device_id = self._store.get_state("device_id", "unknown") or "unknown"
        child_id = self._store.get_state("child_id", policy.get("child_id", "unknown")) or "unknown"
        policy_id = policy.get("policy_id", "unknown")

        for proc in process_iter_fn(["pid", "name", "exe"]):
            try:
                info = proc.info
                name = info.get("name") or ""
                exe_path = info.get("exe")
                pid = int(info["pid"])
                if not name:
                    continue

                exe_sha = self.get_cached_sha256(exe_path)
                is_blocked, reason = self._enforcer.is_app_blocked(name, exe_sha)
                if not is_blocked and exhausted_groups:
                    matched_grp = self._enforcer.match_app_group(name, exe_sha)
                    if matched_grp and matched_grp.get("group_id") in exhausted_groups:
                        st = exhausted_groups[str(matched_grp["group_id"])]
                        is_blocked = True
                        reason = (
                            f"Đã hết ngân sách thời gian hôm nay cho nhóm '{st['label']}' "
                            f"({st['limit_minutes']} phút). Các nhóm khác vẫn dùng bình thường."
                        )
                if not is_blocked:
                    continue

                proc.terminate()
                try:
                    proc.wait(timeout=0.5)
                except Exception:
                    proc.kill()

                ts_dt = self._now_utc_fn() if self._now_utc_fn is not None else datetime.now(timezone.utc)
                self._store.enqueue_event({
                    "ts": ts_dt.astimezone(timezone.utc).isoformat(),
                    "device_id": device_id,
                    "child_id": child_id,
                    "type": "blocked_app",
                    "subject": name,
                    "duration_sec": 0,
                    "policy_id": policy_id,
                })
                if self._on_block:
                    self._on_block(name, reason)
                blocked_hits.append((pid, name, reason))
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue

        return blocked_hits


class ForegroundAppTracker:
    """Theo dõi thời lượng ứng dụng đang mở phục vụ thống kê Top 10 app (F3/NT2)."""

    def __init__(
        self,
        store: LocalStore,
        enforcer: PolicyEnforcer,
        foreground_fn: Callable[[], str | None] = get_foreground_app_name,
        clock_fn: Callable[[], float] = time.monotonic,
        flush_interval_sec: float = 60.0,
        now_utc_fn: Callable[[], datetime] | None = None,
    ) -> None:
        self._store = store
        self._enforcer = enforcer
        self._foreground_fn = foreground_fn
        self._clock_fn = clock_fn
        self._flush_interval_sec = flush_interval_sec
        self._now_utc_fn = now_utc_fn
        self._current_app: str | None = None
        self._started_at: float = 0.0

    def reset(self) -> None:
        self._current_app = None
        self._started_at = 0.0

    def _record_segment(self, app_name: str, duration_sec: int) -> None:
        if duration_sec < 1:
            return
        policy = self._enforcer.current_policy or {}
        device_id = self._store.get_state("device_id", "unknown") or "unknown"
        child_id = self._store.get_state("child_id", policy.get("child_id", "unknown")) or "unknown"
        policy_id = policy.get("policy_id", "unknown")
        ts_dt = self._now_utc_fn() if self._now_utc_fn is not None else datetime.now(timezone.utc)
        self._store.enqueue_event({
            "ts": ts_dt.astimezone(timezone.utc).isoformat(),
            "device_id": device_id,
            "child_id": child_id,
            "type": "app_stop",
            "subject": app_name,
            "duration_sec": duration_sec,
            "policy_id": policy_id,
        })

    def tick(self, is_paused: bool = False) -> None:
        now = self._clock_fn()
        active = None if is_paused else self._foreground_fn()
        if self._current_app and active != self._current_app:
            elapsed = int(round(max(0.0, now - self._started_at)))
            self._record_segment(self._current_app, elapsed)
            self._current_app = None

        if active and active != self._current_app:
            self._current_app = active
            self._started_at = now
        elif self._current_app and (now - self._started_at) >= self._flush_interval_sec:
            elapsed = int(round(now - self._started_at))
            self._record_segment(self._current_app, elapsed)
            self._started_at = now

    def flush(self) -> None:
        if self._current_app:
            elapsed = int(round(max(0.0, self._clock_fn() - self._started_at)))
            self._record_segment(self._current_app, elapsed)
            self._current_app = None
