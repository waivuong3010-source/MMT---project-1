"""Lưu trữ SQLite cục bộ (chính sách cache & hàng đợi sự kiện) trong ProgramData."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
import threading
from typing import Any
import uuid

DEFAULT_DB_PATH = Path(r"C:\ProgramData\OGK-Agent\agent.db")

VALID_EVENT_TYPES = frozenset({
    "app_start",
    "app_stop",
    "domain_query",
    "blocked_app",
    "blocked_domain",
    "quota_warning",
    "locked",
    "unlock_request",
    "override_granted",
})


class LocalStore:
    """Quản lý SQLite cục bộ cho OGK-Agent (thread-safe, chế độ WAL)."""

    def __init__(self, db_path: str | Path = DEFAULT_DB_PATH) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            str(self.db_path),
            check_same_thread=False,
            timeout=10.0,
        )
        self._conn.row_factory = sqlite3.Row
        self._init_db()

    def _init_db(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL;")
            cur.execute("PRAGMA synchronous=NORMAL;")
            cur.execute("PRAGMA busy_timeout=5000;")

            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS device_state (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                )
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS policy_cache (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    policy_json TEXT NOT NULL,
                    policy_version INTEGER NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS event_queue (
                    idempotency_key TEXT PRIMARY KEY,
                    ts TEXT NOT NULL,
                    device_id TEXT NOT NULL,
                    child_id TEXT NOT NULL,
                    type TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    duration_sec INTEGER NOT NULL DEFAULT 0,
                    policy_id TEXT NOT NULL,
                    sent INTEGER NOT NULL DEFAULT 0
                )
                """
            )
            cur.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_event_queue_sent_ts
                ON event_queue (sent, ts)
                """
            )
            self._conn.commit()

    # --- Quản lý trạng thái thiết bị (key-value) ---

    def set_state(self, key: str, value: str) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO device_state (key, value) VALUES (?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value
                """,
                (key, value),
            )
            self._conn.commit()

    def get_state(self, key: str, default: str | None = None) -> str | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT value FROM device_state WHERE key = ?",
                (key,),
            ).fetchone()
            return row["value"] if row is not None else default

    def delete_state(self, key: str) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM device_state WHERE key = ?", (key,))
            self._conn.commit()

    # --- Cache chính sách (Policy JSON) ---

    def save_policy(self, policy: dict[str, Any]) -> None:
        version = int(policy["policy_version"])
        now_utc = datetime.now(timezone.utc).isoformat()
        payload = json.dumps(policy, ensure_ascii=False)
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO policy_cache (id, policy_json, policy_version, updated_at)
                VALUES (1, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    policy_json = excluded.policy_json,
                    policy_version = excluded.policy_version,
                    updated_at = excluded.updated_at
                """,
                (payload, version, now_utc),
            )
            self._conn.commit()

    def get_policy(self) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT policy_json FROM policy_cache WHERE id = 1"
            ).fetchone()
            if row is None:
                return None
            return json.loads(row["policy_json"])

    def get_policy_version(self) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT policy_version FROM policy_cache WHERE id = 1"
            ).fetchone()
            return int(row["policy_version"]) if row is not None else 0

    # --- Hàng đợi sự kiện (F3 / NT2) ---

    def enqueue_event(self, event: dict[str, Any]) -> bool:
        """Thêm sự kiện vào hàng đợi. Trả về True nếu thêm mới, False nếu trùng key."""
        event_type = event["type"]
        if event_type not in VALID_EVENT_TYPES:
            raise ValueError(f"Loại sự kiện không hợp lệ: {event_type}")

        idem_key = event.get("idempotency_key") or str(uuid.uuid4())
        ts = event.get("ts") or datetime.now(timezone.utc).isoformat()

        with self._lock:
            cur = self._conn.execute(
                """
                INSERT OR IGNORE INTO event_queue (
                    idempotency_key, ts, device_id, child_id,
                    type, subject, duration_sec, policy_id, sent
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)
                """,
                (
                    idem_key,
                    ts,
                    event["device_id"],
                    event["child_id"],
                    event_type,
                    event["subject"],
                    int(event.get("duration_sec", 0)),
                    event["policy_id"],
                ),
            )
            self._conn.commit()
            return cur.rowcount > 0

    def get_pending_events(self, limit: int = 100) -> list[dict[str, Any]]:
        """Lấy tối đa `limit` sự kiện chưa gửi theo thứ tự thời gian."""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT idempotency_key, ts, device_id, child_id,
                       type, subject, duration_sec, policy_id
                FROM event_queue
                WHERE sent = 0
                ORDER BY ts ASC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            return [dict(row) for row in rows]

    def mark_events_sent(self, idempotency_keys: list[str]) -> int:
        """Đánh dấu danh sách sự kiện đã gửi thành công lên Server."""
        if not idempotency_keys:
            return 0
        placeholders = ",".join("?" for _ in idempotency_keys)
        with self._lock:
            cur = self._conn.execute(
                f"UPDATE event_queue SET sent = 1 WHERE idempotency_key IN ({placeholders})",
                idempotency_keys,
            )
            self._conn.commit()
            return cur.rowcount

    # --- Xóa toàn bộ dữ liệu cục bộ (WIPE_LOCAL_DATA) ---

    def wipe_all(self) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM device_state")
            self._conn.execute("DELETE FROM policy_cache")
            self._conn.execute("DELETE FROM event_queue")
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()
