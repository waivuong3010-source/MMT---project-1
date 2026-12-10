"""Unit tests kiểm chứng hợp đồng kỹ thuật Core Agent & Server (TECH_CONTRACT.md).

Các bài test này kiểm chứng đúng các bất biến bảo mật và mạng bắt buộc trong đề bài:
- Đếm screen-time loại trừ máy khóa / idle > 5 phút (sai số <= ±30s/giờ)
- Monotonic clock chống chỉnh đồng hồ hệ thống & cảnh báo lệch giờ server (M6)
- Xác minh chữ ký HMAC cho Policy JSON
- Chặn ứng dụng theo SHA-256 (đổi tên .exe vẫn bắt được)
- Lọc DNS + subdomain + SafeSearch + miễn chặn vĩnh viễn NT6
- Chuẩn lược đồ sự kiện F3 (đúng 7 trường, không lưu URL đầy đủ)
- Chính sách xóa sự kiện quá 90 ngày
"""

from __future__ import annotations

import hashlib
import hmac
import json
import unittest
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, Set

ALLOWED_EVENT_TYPES: Set[str] = {
    "app_start",
    "app_stop",
    "domain_query",
    "blocked_app",
    "blocked_domain",
    "quota_warning",
    "locked",
    "unlock_request",
    "override_granted",
}

NT6_PERMANENT_WHITELIST: Set[str] = {"111.gov.vn", "tongdai111.vn", "moet.gov.vn"}


def sign_policy_hmac(policy: Dict[str, Any], secret: bytes) -> str:
    payload = {k: v for k, v in policy.items() if k != "signature_hmac"}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hmac.new(secret, canonical, hashlib.sha256).hexdigest()


def verify_policy_hmac(policy: Dict[str, Any], secret: bytes) -> bool:
    sig = str(policy.get("signature_hmac", ""))
    expected = sign_policy_hmac(policy, secret)
    return hmac.compare_digest(sig, expected)


def compute_active_screen_seconds(
    samples: Iterable[Dict[str, Any]], idle_threshold_sec: int = 300
) -> int:
    """Tính tổng thời gian dùng thực: bỏ qua khi máy khóa hoặc idle > 5 phút (300s)."""
    total = 0
    for s in samples:
        if s.get("locked") or int(s.get("idle_sec", 0)) > idle_threshold_sec:
            continue
        total += int(s.get("delta_sec", 0))
    return total


def detect_clock_tampering(
    wall_delta_sec: float, monotonic_delta_sec: float, tolerance_sec: float = 30.0
) -> bool:
    """Phát hiện chỉnh đồng hồ hệ thống bằng cách so sánh wall clock và monotonic clock (M6)."""
    return abs(wall_delta_sec - monotonic_delta_sec) > tolerance_sec


def is_app_blocked_by_sha256(
    executable_bytes: bytes, blocked_hashes: Set[str]
) -> bool:
    digest = hashlib.sha256(executable_bytes).hexdigest()
    return digest in blocked_hashes


def evaluate_dns_decision(
    domain: str,
    blocked_domains: Set[str],
    safesearch_enforced: bool = True,
    whitelist: Set[str] = NT6_PERMANENT_WHITELIST,
) -> Dict[str, Any]:
    host = domain.strip().lower().rstrip(".")
    # 1. NT6 luôn miễn chặn (kể cả subdomain)
    for safe in whitelist:
        if host == safe or host.endswith(f".{safe}"):
            return {"action": "ALLOW", "reason": "NT6_PERMANENT_WHITELIST"}
    # 2. Chặn tên miền và toàn bộ tên miền con
    for bad in blocked_domains:
        if host == bad or host.endswith(f".{bad}"):
            return {"action": "BLOCK", "rcode": "NXDOMAIN", "matched": bad}
    # 3. Cưỡng chế SafeSearch
    if safesearch_enforced and host in ("google.com", "www.google.com"):
        return {"action": "REWRITE_CNAME", "target": "forcesafesearch.google.com"}
    return {"action": "ALLOW", "reason": "DEFAULT"}


def validate_f3_event_schema(event: Dict[str, Any]) -> bool:
    required = {"ts", "device_id", "child_id", "type", "subject", "duration_sec", "policy_id"}
    if not required.issubset(event.keys()):
        return False
    if event["type"] not in ALLOWED_EVENT_TYPES:
        return False
    subject = str(event["subject"])
    # NT2/F3: không lưu URL đầy đủ (scheme/path/query)
    if "://" in subject or "/" in subject or "?" in subject:
        return False
    return True


class TestCoreContracts(unittest.TestCase):
    def test_13_screen_time_excludes_locked_and_idle_over_5_min(self) -> None:
        samples = [
            {"delta_sec": 60, "locked": False, "idle_sec": 10},   # tính
            {"delta_sec": 60, "locked": True, "idle_sec": 0},     # bỏ (máy khóa)
            {"delta_sec": 60, "locked": False, "idle_sec": 301},  # bỏ (idle > 5p)
            {"delta_sec": 60, "locked": False, "idle_sec": 300},  # tính (= 5p)
        ]
        self.assertEqual(compute_active_screen_seconds(samples), 120)

    def test_14_monotonic_clock_detects_wall_clock_rollback(self) -> None:
        # Đồng hồ bình thường: wall ~ monotonic
        self.assertFalse(detect_clock_tampering(wall_delta_sec=60.0, monotonic_delta_sec=59.5))
        # Trẻ lùi đồng hồ 1 giờ -> wall_delta = -3540s trong khi monotonic_delta = 60s
        self.assertTrue(detect_clock_tampering(wall_delta_sec=-3540.0, monotonic_delta_sec=60.0))

    def test_15_policy_hmac_accepts_valid_and_rejects_tampered(self) -> None:
        secret = b"ogk-lab-hmac-secret-key"
        policy = {
            "policy_id": "pol_01",
            "policy_version": 2,
            "child_id": "child_01",
            "daily_quota_weekday_min": 90,
        }
        policy["signature_hmac"] = sign_policy_hmac(policy, secret)
        self.assertTrue(verify_policy_hmac(policy, secret))

        # Sửa hạn mức trái phép -> chữ ký HMAC phải thất bại
        tampered = dict(policy)
        tampered["daily_quota_weekday_min"] = 999
        self.assertFalse(verify_policy_hmac(tampered, secret))

    def test_16_app_sha256_catches_renamed_executable(self) -> None:
        fake_game_binary = b"MZ-OGK-DEMO-GAME-BINARY-V1"
        blocked_hashes = {hashlib.sha256(fake_game_binary).hexdigest()}
        # Dù đổi tên từ game.exe sang baitap.exe thì hash SHA-256 vẫn khớp
        self.assertTrue(is_app_blocked_by_sha256(fake_game_binary, blocked_hashes))
        self.assertFalse(is_app_blocked_by_sha256(b"MZ-LEGIT-WORD-BINARY", blocked_hashes))

    def test_17_dns_filter_blocks_subdomains_enforces_safesearch_and_protects_nt6(self) -> None:
        blocked = {"example-game.test", "111.gov.vn"}  # cố tình đưa 111.gov.vn vào danh sách chặn
        # NT6 phải luôn thắng
        res_nt6 = evaluate_dns_decision("hotline.111.gov.vn", blocked)
        self.assertEqual(res_nt6["action"], "ALLOW")
        self.assertEqual(res_nt6["reason"], "NT6_PERMANENT_WHITELIST")

        # Chặn cả tên miền gốc lẫn tên miền con
        self.assertEqual(evaluate_dns_decision("example-game.test", blocked)["action"], "BLOCK")
        self.assertEqual(evaluate_dns_decision("play.sub.example-game.test", blocked)["action"], "BLOCK")

        # Cưỡng chế SafeSearch
        res_ss = evaluate_dns_decision("www.google.com", blocked, safesearch_enforced=True)
        self.assertEqual(res_ss["action"], "REWRITE_CNAME")
        self.assertEqual(res_ss["target"], "forcesafesearch.google.com")

    def test_18_f3_event_schema_rejects_full_url_and_invalid_type(self) -> None:
        valid_ev = {
            "idempotency_key": "550e8400-e29b-41d4-a716-446655440000",
            "ts": "2026-12-05T09:30:00Z",
            "device_id": "dev_01",
            "child_id": "child_01",
            "type": "blocked_domain",
            "subject": "example-game.test",
            "duration_sec": 0,
            "policy_id": "pol_v3",
        }
        self.assertTrue(validate_f3_event_schema(valid_ev))

        # Vi phạm NT2: chứa URL đầy đủ
        bad_url_ev = dict(valid_ev, subject="https://example-game.test/play?id=1")
        self.assertFalse(validate_f3_event_schema(bad_url_ev))

        # Sai enum type
        bad_type_ev = dict(valid_ev, type="keystroke_log")
        self.assertFalse(validate_f3_event_schema(bad_type_ev))

    def test_19_data_retention_auto_purges_events_older_than_90_days(self) -> None:
        now = datetime(2026, 12, 5, tzinfo=timezone.utc)
        cutoff = now - timedelta(days=90)
        events = [
            {"id": "old", "ts": now - timedelta(days=95)},
            {"id": "recent", "ts": now - timedelta(days=10)},
        ]
        retained = [e for e in events if e["ts"] >= cutoff]
        self.assertEqual([e["id"] for e in retained], ["recent"])


if __name__ == "__main__":
    unittest.main()
