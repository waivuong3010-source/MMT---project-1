"""Unit tests cho agent.src.policy_enforcer."""

from datetime import datetime
from pathlib import Path
import sys

import pytest

AGENT_DIR = Path(__file__).resolve().parents[2] / "agent"
if str(AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(AGENT_DIR))

from src.local_store import LocalStore  # noqa: E402
from src.policy_enforcer import PolicyEnforcer, compute_policy_hmac  # noqa: E402

SECRET = "test-hmac-secret-key"


def make_signed_policy(version: int = 1, **overrides) -> dict:
    policy = {
        "policy_id": "pol_01",
        "policy_version": version,
        "child_id": "child_01",
        "age_group": "6-11",
        "daily_quota_weekday_min": 90,
        "daily_quota_weekend_min": 120,
        "schedule_matrix_7x48": [[1] * 48 for _ in range(7)],
        "blocked_apps": [{"name": "game.exe", "sha256": "deadbeef1234"}],
        "allowed_apps": [],
        "blocked_categories": ["social"],
        "custom_blocked_domains": ["example-game.com"],
        "permanent_whitelist_domains": ["111.gov.vn"],
        "safesearch_enforced": True,
        "offline_grace_days": 3,
        "offline_fallback": "fail-open",
    }
    policy.update(overrides)
    policy["signature_hmac"] = compute_policy_hmac(policy, SECRET)
    return policy


@pytest.fixture()
def enforcer(tmp_path: Path):
    store = LocalStore(tmp_path / "enforcer.db")
    enf = PolicyEnforcer(store, SECRET)
    yield enf
    store.close()


def test_apply_policy_accepts_valid_and_rejects_tampered(enforcer: PolicyEnforcer) -> None:
    valid = make_signed_policy(version=1)
    assert enforcer.apply_policy(valid) is True

    tampered = make_signed_policy(version=2)
    tampered["daily_quota_weekday_min"] = 999  # Sửa nội dung sau khi ký
    assert enforcer.apply_policy(tampered) is False
    assert enforcer.current_policy["policy_version"] == 1


def test_apply_policy_rejects_version_rollback(enforcer: PolicyEnforcer) -> None:
    assert enforcer.apply_policy(make_signed_policy(version=3)) is True
    assert enforcer.apply_policy(make_signed_policy(version=2)) is False
    assert enforcer.current_policy["policy_version"] == 3


def test_domain_blocking_and_subdomain_and_nt6_whitelist(enforcer: PolicyEnforcer) -> None:
    pol = make_signed_policy(
        version=1,
        custom_blocked_domains=["example-game.com", "111.gov.vn"],
    )
    assert enforcer.apply_policy(pol) is True

    # Chặn domain gốc và subdomain
    assert enforcer.is_domain_blocked("example-game.com") is True
    assert enforcer.is_domain_blocked("play.example-game.com") is True
    # Không chặn nhầm domain chỉ có hậu tố giống
    assert enforcer.is_domain_blocked("notexample-game.com") is False
    # Whitelist vĩnh viễn NT6 luôn được ưu tiên dù có nằm trong blocked
    assert enforcer.is_domain_blocked("111.gov.vn") is False
    assert enforcer.is_domain_blocked("hotro.111.gov.vn") is False


def test_app_blocking_catches_renamed_exe_by_sha256(enforcer: PolicyEnforcer) -> None:
    assert enforcer.apply_policy(make_signed_policy(version=1)) is True

    # Đổi tên game.exe thành word.exe nhưng SHA-256 vẫn khớp
    blocked, reason = enforcer.is_app_blocked("word.exe", "DEADBEEF1234")
    assert blocked is True
    assert "SHA-256" in reason

    allowed, _ = enforcer.is_app_blocked("notepad.exe", "00001111")
    assert allowed is False


def test_schedule_matrix_7x48_and_daily_quota(enforcer: PolicyEnforcer) -> None:
    matrix = [[1] * 48 for _ in range(7)]
    # Thứ 2 (index 0), khung 22:00-22:30 (slot 44) = 0 (cấm)
    matrix[0][44] = 0
    assert enforcer.apply_policy(make_signed_policy(version=1, schedule_matrix_7x48=matrix)) is True

    # 2026-12-07 là Thứ 2
    assert enforcer.is_within_schedule(datetime(2026, 12, 7, 21, 59)) is True
    assert enforcer.is_within_schedule(datetime(2026, 12, 7, 22, 15)) is False
    assert enforcer.get_daily_quota_minutes(datetime(2026, 12, 7, 10, 0)) == 90
    # 2026-12-12 là Thứ 7
    assert enforcer.get_daily_quota_minutes(datetime(2026, 12, 12, 10, 0)) == 120


def test_allowed_apps_and_policy_embedded_categories_and_allowed_domains(enforcer: PolicyEnforcer) -> None:
    pol = make_signed_policy(
        version=1,
        blocked_apps=[{"name": "game.exe", "sha256": "deadbeef1234"}],
        allowed_apps=[{"name": "game.exe", "sha256": "deadbeef1234"}],
        category_blocked_domains=["social-sim.example"],
        allowed_domains=["allow.social-sim.example"],
    )
    assert enforcer.apply_policy(pol) is True

    # allowed_apps ưu tiên hơn blocked_apps
    blocked, _ = enforcer.is_app_blocked("game.exe", "deadbeef1234")
    assert blocked is False

    # category_blocked_domains từ chính sách tự áp dụng khi không truyền tham số ngoài
    assert enforcer.is_domain_blocked("social-sim.example") is True
    assert enforcer.is_domain_blocked("allow.social-sim.example") is False


def test_app_group_matching_prioritizes_sha256_over_name(enforcer: PolicyEnforcer) -> None:
    pol = make_signed_policy(
        version=1,
        app_group_budgets=[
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
                "apps": [{"name": "roblox.exe", "sha256": "f" * 64}],
            },
        ],
    )
    assert enforcer.apply_policy(pol) is True
    # Đổi tên roblox.exe thành scratch.exe để lách vào nhóm Học tập -> SHA-256 vẫn nhận diện là Trò chơi
    matched = enforcer.match_app_group("scratch.exe", "f" * 64)
    assert matched is not None
    assert matched["group_id"] == "games"

    study_match = enforcer.match_app_group("scratch.exe", "0" * 64)
    assert study_match is not None
    assert study_match["group_id"] == "study"
