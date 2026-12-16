"""Kiểm tra toàn vẹn chính sách (HMAC-SHA256) và điều phối tra cứu luật thực thi."""

from __future__ import annotations

from datetime import datetime
import hashlib
import hmac
import json
from typing import Any

from src.local_store import LocalStore

# Danh sách miễn chặn vĩnh viễn mặc định (NT6: bảo vệ quyền trẻ em & khẩn cấp)
DEFAULT_PERMANENT_WHITELIST: frozenset[str] = frozenset({
    "111.gov.vn",
    "tongdai111.vn",
    "chinhphu.vn",
    "moet.gov.vn",
})


def canonical_policy_bytes(policy: dict[str, Any]) -> bytes:
    """Chuẩn hóa Policy JSON (bỏ signature_hmac, sắp xếp key) để tính HMAC."""
    payload = {k: v for k, v in policy.items() if k != "signature_hmac"}
    serialized = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return serialized.encode("utf-8")


def compute_policy_hmac(policy: dict[str, Any], secret_key: str) -> str:
    """Tính chữ ký HMAC-SHA256 dạng hex cho Policy JSON."""
    return hmac.new(
        secret_key.encode("utf-8"),
        canonical_policy_bytes(policy),
        hashlib.sha256,
    ).hexdigest()


def verify_policy_hmac(policy: dict[str, Any], secret_key: str) -> bool:
    """Kiểm tra chữ ký HMAC-SHA256 của Policy bằng so sánh hằng thời gian."""
    sig = policy.get("signature_hmac")
    if not isinstance(sig, str) or not sig:
        return False
    expected = compute_policy_hmac(policy, secret_key)
    return hmac.compare_digest(sig.lower(), expected.lower())


def _normalize_domain(domain: str) -> str:
    return domain.strip().lower().rstrip(".")


def _domain_matches(target: str, rule_domain: str) -> bool:
    """Trả về True nếu target trùng khớp hoặc là subdomain của rule_domain."""
    t = _normalize_domain(target)
    r = _normalize_domain(rule_domain)
    if not t or not r:
        return False
    return t == r or t.endswith(f".{r}")


class PolicyEnforcer:
    """Xác minh, lưu trữ và tra cứu luật từ Policy JSON hiện hành."""

    def __init__(self, store: LocalStore, hmac_secret: str) -> None:
        self._store = store
        self._hmac_secret = hmac_secret
        self._policy: dict[str, Any] | None = store.get_policy()

    @property
    def current_policy(self) -> dict[str, Any] | None:
        return self._policy

    def apply_policy(self, policy: dict[str, Any]) -> bool:
        """Xác minh HMAC & phiên bản trước khi lưu cache và áp dụng."""
        if not verify_policy_hmac(policy, self._hmac_secret):
            return False

        new_version = int(policy.get("policy_version", 0))
        current_version = self._store.get_policy_version()
        if new_version < current_version:
            # Chống tấn công hạ cấp phiên bản chính sách (rollback)
            return False

        self._store.save_policy(policy)
        self._policy = policy
        return True

    def is_domain_whitelisted(self, domain: str) -> bool:
        """Kiểm tra tên miền có thuộc whitelist vĩnh viễn NT6 hay không."""
        whitelist = set(DEFAULT_PERMANENT_WHITELIST)
        if self._policy:
            whitelist.update(self._policy.get("permanent_whitelist_domains", []))
        return any(_domain_matches(domain, w) for w in whitelist)

    def is_domain_blocked(
        self,
        domain: str,
        category_blocked_domains: set[str] | None = None,
    ) -> bool:
        """Kiểm tra tên miền có bị chặn không (luôn ưu tiên whitelist NT6 và allowed_domains trước)."""
        if self.is_domain_whitelisted(domain):
            return False
        if not self._policy:
            return False

        allowed_domains = self._policy.get("allowed_domains", [])
        if any(_domain_matches(domain, a) for a in allowed_domains):
            return False

        custom_blocked = self._policy.get("custom_blocked_domains", [])
        if any(_domain_matches(domain, b) for b in custom_blocked):
            return True

        effective_categories = (
            category_blocked_domains
            if category_blocked_domains is not None
            else set(self._policy.get("category_blocked_domains", []))
        )
        if effective_categories:
            return any(_domain_matches(domain, b) for b in effective_categories)

        return False

    def is_app_blocked(self, exe_name: str, exe_sha256: str | None = None) -> tuple[bool, str]:
        """Kiểm tra ứng dụng có bị chặn theo SHA-256 hoặc tên tiến trình không."""
        if not self._policy:
            return False, ""

        norm_name = exe_name.strip().lower()
        norm_hash = (exe_sha256 or "").strip().lower()

        for entry in self._policy.get("allowed_apps", []):
            entry_hash = str(entry.get("sha256", "")).strip().lower()
            entry_name = str(entry.get("name", "")).strip().lower()
            if entry_hash and norm_hash and entry_hash == norm_hash:
                return False, ""
            if not entry_hash and entry_name and entry_name == norm_name:
                return False, ""

        for entry in self._policy.get("blocked_apps", []):
            entry_hash = str(entry.get("sha256", "")).strip().lower()
            entry_name = str(entry.get("name", "")).strip().lower()

            if entry_hash and norm_hash and entry_hash == norm_hash:
                return True, f"Ứng dụng bị chặn theo mã SHA-256 ({entry_name or norm_name})"
            if entry_name and entry_name == norm_name:
                return True, f"Ứng dụng bị chặn theo tên ({entry_name})"

        return False, ""

    def is_within_schedule(self, now_local: datetime) -> bool:
        """Kiểm tra thời điểm hiện tại có nằm trong khung giờ cho phép (ma trận 7x48)."""
        if not self._policy:
            return True
        matrix = self._policy.get("schedule_matrix_7x48")
        if not matrix or len(matrix) != 7:
            return True

        day_idx = now_local.weekday()  # 0 = Thứ 2 ... 6 = Chủ nhật
        slot_idx = now_local.hour * 2 + (now_local.minute // 30)
        day_row = matrix[day_idx]
        if len(day_row) != 48:
            return True
        return bool(day_row[slot_idx])

    def get_daily_quota_minutes(self, now_local: datetime) -> int:
        """Trả về hạn mức phút/ngày theo ngày thường (T2–T6) hoặc cuối tuần (T7–CN)."""
        if not self._policy:
            return 120
        if now_local.weekday() >= 5:
            return int(self._policy.get("daily_quota_weekend_min", 120))
        return int(self._policy.get("daily_quota_weekday_min", 90))
