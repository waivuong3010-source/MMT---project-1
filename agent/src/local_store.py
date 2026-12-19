"""Lưu trữ SQLite cục bộ (chính sách cache & hàng đợi sự kiện) trong ProgramData."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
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
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS local_audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL
                )
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS device_requests_cache (
                    local_id TEXT PRIMARY KEY,
                    server_id TEXT,
                    kind TEXT NOT NULL,
                    requested_minutes INTEGER,
                    subject TEXT,
                    reason TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending',
                    parent_note TEXT NOT NULL DEFAULT '',
                    ts TEXT NOT NULL,
                    synced INTEGER NOT NULL DEFAULT 0,
                    notified INTEGER NOT NULL DEFAULT 0
                )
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

    def get_json_state(self, key: str, default: Any = None) -> Any:
        raw = self.get_state(key)
        if not raw:
            return default
        try:
            return json.loads(raw)
        except ValueError:
            return default

    def set_json_state(self, key: str, value: Any) -> None:
        self.set_state(key, json.dumps(value, ensure_ascii=False))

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

    def purge_old_sent_events(self, retention_days: int = 90) -> int:
        """Dọn dẹp cục bộ các sự kiện đã đồng bộ quá hạn lưu trữ (F3)."""
        cutoff = (datetime.now(timezone.utc) - timedelta(days=retention_days)).isoformat()
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM event_queue WHERE sent = 1 AND ts < ?",
                (cutoff,),
            )
            self._conn.commit()
            return cur.rowcount

    # --- Nhật ký minh bạch cục bộ (NT5) ---

    def add_audit_log(self, actor: str, action: str, ts: str | None = None) -> None:
        now_ts = ts or datetime.now(timezone.utc).isoformat()
        with self._lock:
            self._conn.execute(
                "INSERT INTO local_audit_logs (ts, actor, action) VALUES (?, ?, ?)",
                (now_ts, actor, action),
            )
            self._conn.commit()

    def get_recent_audit_logs(self, limit: int = 30) -> list[dict[str, str]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT ts, actor, action FROM local_audit_logs ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [dict(row) for row in rows]

    # --- Cache & hàng đợi yêu cầu của trẻ (NT3) ---

    def queue_child_request(
        self,
        kind: str,
        reason: str,
        requested_minutes: int | None = None,
        subject: str | None = None,
        synced: bool = False,
        server_id: str | None = None,
    ) -> str:
        local_id = str(uuid.uuid4())
        ts = datetime.now(timezone.utc).isoformat()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO device_requests_cache (
                    local_id, server_id, kind, requested_minutes,
                    subject, reason, status, parent_note, ts, synced, notified
                ) VALUES (?, ?, ?, ?, ?, ?, 'pending', '', ?, ?, 0)
                """,
                (local_id, server_id, kind, requested_minutes, subject, reason, ts, int(synced)),
            )
            self._conn.commit()
        return local_id

    def get_unsynced_child_requests(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT local_id, kind, requested_minutes, subject, reason, ts
                FROM device_requests_cache
                WHERE synced = 0
                ORDER BY ts ASC
                """
            ).fetchall()
            return [dict(row) for row in rows]

    def mark_child_request_synced(self, local_id: str, server_id: str) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE device_requests_cache SET synced = 1, server_id = ? WHERE local_id = ?",
                (server_id, local_id),
            )
            self._conn.commit()

    def sync_server_requests_and_pop_responses(
        self, server_requests: list[dict[str, Any]]
    ) -> list[dict[str, Any]]:
        """Cập nhật trạng thái yêu cầu từ Server và trả về các phản hồi mới duyệt/từ chối."""
        new_responses: list[dict[str, Any]] = []
        with self._lock:
            for item in server_requests:
                srv_id = str(item.get("id", ""))
                status = str(item.get("status", "pending"))
                note = str(item.get("parent_note") or "")
                if not srv_id:
                    continue
                row = self._conn.execute(
                    "SELECT local_id, status, notified FROM device_requests_cache WHERE server_id = ?",
                    (srv_id,),
                ).fetchone()
                if row is None:
                    self._conn.execute(
                        """
                        INSERT INTO device_requests_cache (
                            local_id, server_id, kind, requested_minutes,
                            subject, reason, status, parent_note, ts, synced, notified
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
                        """,
                        (
                            srv_id,
                            srv_id,
                            str(item.get("kind", "extra_time")),
                            item.get("requested_minutes"),
                            item.get("subject"),
                            str(item.get("reason", "")),
                            status,
                            note,
                            str(item.get("ts") or datetime.now(timezone.utc).isoformat()),
                            1 if status in ("approved", "denied") else 0,
                        ),
                    )
                    continue

                if status in ("approved", "denied") and int(row["notified"]) == 0:
                    new_responses.append({"approved": status == "approved", "note": note})
                    self._conn.execute(
                        """
                        UPDATE device_requests_cache
                        SET status = ?, parent_note = ?, notified = 1
                        WHERE local_id = ?
                        """,
                        (status, note, row["local_id"]),
                    )
                elif status != row["status"]:
                    self._conn.execute(
                        "UPDATE device_requests_cache SET status = ?, parent_note = ? WHERE local_id = ?",
                        (status, note, row["local_id"]),
                    )
            self._conn.commit()
        return new_responses

    # --- Thống kê trong ngày phục vụ màn hình minh bạch trẻ (NT5) ---

    def get_today_transparency_summary(self, start_utc: datetime) -> dict[str, Any]:
        """Tổng hợp top app, top domain và số lần bị chặn từ start_utc đến hiện tại."""
        app_seconds: dict[str, int] = {}
        domain_counts: dict[str, int] = {}
        blocked_count = 0

        with self._lock:
            rows = self._conn.execute(
                """
                SELECT ts, type, subject, duration_sec
                FROM event_queue
                ORDER BY ts DESC
                LIMIT 5000
                """
            ).fetchall()

        for row in rows:
            raw_ts = str(row["ts"])
            if raw_ts.endswith("Z"):
                raw_ts = raw_ts[:-1] + "+00:00"
            try:
                dt = datetime.fromisoformat(raw_ts)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
            except ValueError:
                continue
            if dt < start_utc:
                continue

            etype = row["type"]
            subject = row["subject"]
            duration = int(row["duration_sec"] or 0)
            if etype in ("app_stop", "app_start") and duration > 0:
                app_seconds[subject] = app_seconds.get(subject, 0) + duration
            elif etype in ("domain_query", "blocked_domain"):
                domain_counts[subject] = domain_counts.get(subject, 0) + 1
            if etype in ("blocked_app", "blocked_domain"):
                blocked_count += 1

        top_apps = [
            {"subject": subj, "minutes": round(sec / 60)}
            for subj, sec in sorted(app_seconds.items(), key=lambda x: x[1], reverse=True)[:10]
        ]
        top_domains = [
            {"subject": subj, "count": cnt}
            for subj, cnt in sorted(domain_counts.items(), key=lambda x: x[1], reverse=True)[:10]
        ]
        return {
            "top_apps": top_apps,
            "top_domains": top_domains,
            "blocked_count": blocked_count,
            "audit_logs": self.get_recent_audit_logs(),
        }

    # --- Xóa toàn bộ dữ liệu cục bộ (WIPE_LOCAL_DATA) ---

    def wipe_all(self) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM device_state")
            self._conn.execute("DELETE FROM policy_cache")
            self._conn.execute("DELETE FROM event_queue")
            self._conn.execute("DELETE FROM local_audit_logs")
            self._conn.execute("DELETE FROM device_requests_cache")
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()
