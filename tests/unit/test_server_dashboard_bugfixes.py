"""Regression unit tests cho toàn bộ các bản sửa lỗi ở tầng OGK-Server và Dashboard."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import time

from fastapi.testclient import TestClient
import pytest
from starlette.websockets import WebSocketDisconnect

from tests.server_testkit import (
    ADMIN,
    PARENT,
    create_enroll_code,
    csrf_headers,
    first_child_id,
    login,
    make_server,
)

from app import database  # noqa: E402
from app.models import AuditLog, Event, SystemMeta, User  # noqa: E402
from app.security import hash_password, rate_limiter, totp_code  # noqa: E402
from app.services import purge_expired, verify_audit_chain  # noqa: E402
from dashboard.app_adapter import (  # noqa: E402
    DashboardRenderer,
    build_demo_context,
    default_schedule_matrix_7x48,
    export_weekly_report_csv,
    parse_policy_form,
)


def test_totp_setup_409_when_enabled_and_login_rejects_replay(tmp_path: Path) -> None:
    client = make_server(tmp_path)
    info = login(client, *PARENT)
    hdr = csrf_headers(info)

    secret = client.post("/auth/totp/setup", headers=hdr).json()["secret"]
    now_ts = time.time()
    enable_code = totp_code(secret, for_time=now_ts - 30)
    code = totp_code(secret, for_time=now_ts)
    assert client.post("/auth/totp/enable", json={"totp_code": enable_code}, headers=hdr).status_code == 200

    # Khi 2FA đang bật -> gọi lại /auth/totp/setup phải trả 409 Conflict (không ghi đè secret đang dùng)
    assert client.post("/auth/totp/setup", headers=hdr).status_code == 409

    # Đăng xuất và đăng nhập lần 1 bằng mã TOTP hiện tại -> thành công
    client.post("/auth/logout", headers=hdr)
    pre_csrf = client.get("/auth/csrf").json()["csrf_token"]
    r1 = client.post(
        "/auth/login",
        json={"username": PARENT[0], "password": PARENT[1], "totp_code": code, "csrf_token": pre_csrf},
    )
    assert r1.status_code == 200
    hdr1 = csrf_headers(r1.json())
    client.post("/auth/logout", headers=hdr1)

    # Phát lại cùng mã TOTP đó trong cùng khung 30 giây -> bị từ chối 401 (chống replay)!
    pre_csrf2 = client.get("/auth/csrf").json()["csrf_token"]
    r2 = client.post(
        "/auth/login",
        json={"username": PARENT[0], "password": PARENT[1], "totp_code": code, "csrf_token": pre_csrf2},
    )
    assert r2.status_code == 401


def test_events_batch_duplicate_inside_same_batch_preserves_valid_events(tmp_path: Path) -> None:
    client = make_server(tmp_path)
    info = login(client, *PARENT)
    cid = first_child_id(client)
    code = create_enroll_code(client, info, cid)
    enr = client.post("/enroll", json={"code": code, "device_fingerprint": "fp-batch-dup"}).json()
    dev_hdr = {"Authorization": f"Bearer {enr['access_token']}"}

    # Gửi lô chứa 2 sự kiện trùng idempotency_key + 1 sự kiện hợp lệ khác
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    r = client.post(
        "/events",
        headers=dev_hdr,
        json={
            "events": [
                {"idempotency_key": "dup-00000001", "ts": now_iso, "type": "blocked_domain", "subject": "roblox.com", "duration_sec": 0, "policy_id": enr["policy_id"]},
                {"idempotency_key": "dup-00000001", "ts": now_iso, "type": "blocked_domain", "subject": "roblox.com", "duration_sec": 0, "policy_id": enr["policy_id"]},
                {"idempotency_key": "ok-000000002", "ts": now_iso, "type": "app_stop", "subject": "scratch.exe", "duration_sec": 120, "policy_id": enr["policy_id"]},
            ]
        },
    )
    assert r.status_code == 200
    body = r.json()
    assert body["accepted"] == 2 and body["duplicates"] == 1 and body["rejected"] == 0

    db = database.SessionLocal()
    try:
        assert db.query(Event).filter(Event.idempotency_key.in_(["dup-00000001", "ok-000000002"])).count() == 2
    finally:
        db.close()


def test_false_positive_subdomain_does_not_unblock_parent_domain(tmp_path: Path) -> None:
    client = make_server(tmp_path)
    info = login(client, *PARENT)
    cid = first_child_id(client)
    hdr = csrf_headers(info)
    code = create_enroll_code(client, info, cid)
    enr = client.post("/enroll", json={"code": code, "device_fingerprint": "fp-fp-sub"}).json()
    dev_hdr = {"Authorization": f"Bearer {enr['access_token']}"}

    client.put(f"/policies/{cid}", json={"custom_blocked_domains": ["roblox.com"]}, headers=hdr)
    req = client.post(
        "/device/requests",
        headers=dev_hdr,
        json={"kind": "false_positive", "subject": "ok.roblox.com", "reason": "Trang tài liệu học lập trình"},
    ).json()

    dec = client.post(
        f"/requests/{req['id']}/decide",
        headers=hdr,
        json={"decision": "approved", "note": "Chỉ mở riêng subdomain ok.roblox.com"},
    )
    assert dec.status_code == 200
    pol = client.get(f"/policies/{cid}").json()
    assert "ok.roblox.com" in pol["allowed_domains"]
    # Miền cha roblox.com KHÔNG ĐƯỢC bị xóa khỏi danh sách chặn!
    assert "roblox.com" in pol["custom_blocked_domains"]


def test_ws_invalid_token_closes_with_4401(tmp_path: Path) -> None:
    client = make_server(tmp_path)
    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect("/commands", headers={"Authorization": "Bearer invalid-tok"}) as ws:
            ws.receive_json()
    assert exc_info.value.code == 4401


def test_audit_chain_detects_null_hash_and_validates_pruned_anchor(tmp_path: Path) -> None:
    client = make_server(tmp_path)
    info = login(client, *PARENT)
    cid = first_child_id(client)
    hdr = csrf_headers(info)
    client.put(f"/policies/{cid}", json={"daily_quota_weekday_min": 70}, headers=hdr)
    client.put(f"/policies/{cid}", json={"daily_quota_weekday_min": 80}, headers=hdr)

    db = database.SessionLocal()
    try:
        assert verify_audit_chain(db)["valid"] is True

        # Giả lập bản ghi cũ > 365 ngày (audit_retention_days) -> purge_expired() tạo neo HMAC trong SystemMeta
        first_row = db.query(AuditLog).order_by(AuditLog.id.asc()).first()
        assert first_row is not None
        first_row.ts = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=370)
        db.commit()

        purge_expired(db)
        assert db.query(SystemMeta).filter(SystemMeta.key == "audit_pruned_anchor").first() is not None
        res_after_prune = verify_audit_chain(db)
        assert res_after_prune["valid"] is True

        # Nếu kẻ xấu xóa thêm dòng đầu mà không có chữ ký neo hợp lệ -> bị phát hiện ngay!
        next_first = db.query(AuditLog).order_by(AuditLog.id.asc()).first()
        assert next_first is not None
        db.delete(next_first)
        db.commit()
        assert verify_audit_chain(db)["valid"] is False
    finally:
        db.close()


def test_audit_chain_detects_mid_chain_null_entry_hash(tmp_path: Path) -> None:
    client = make_server(tmp_path)
    info = login(client, *PARENT)
    cid = first_child_id(client)
    hdr = csrf_headers(info)
    client.put(f"/policies/{cid}", json={"daily_quota_weekday_min": 75}, headers=hdr)
    client.put(f"/policies/{cid}", json={"daily_quota_weekday_min": 85}, headers=hdr)

    db = database.SessionLocal()
    try:
        rows = db.query(AuditLog).order_by(AuditLog.id.asc()).all()
        assert len(rows) >= 2
        rows[-1].entry_hash = None
        db.commit()
        res = verify_audit_chain(db)
        assert res["valid"] is False
        assert res["broken_at_id"] == rows[-1].id
    finally:
        db.close()


def test_reward_idor_does_not_leak_other_parent_child_id(tmp_path: Path) -> None:
    client = make_server(tmp_path)
    info1 = login(client, *PARENT)
    cid1 = first_child_id(client)
    task = client.post(
        "/rewards",
        json={"child_id": cid1, "title": "Làm bài tập", "reward_minutes": 15},
        headers=csrf_headers(info1),
    ).json()

    db = database.SessionLocal()
    try:
        db.add(
            User(
                id="usr_other_parent",
                username="other_parent",
                password_hash=hash_password("OtherParent@2026"),
                role="parent",
            )
        )
        db.commit()
    finally:
        db.close()

    other = TestClient(client.app, base_url="https://testserver")
    info2 = login(other, "other_parent", "OtherParent@2026")
    r_dec = other.post(
        f"/dashboard/rewards/{task['id']}/decide",
        data={"csrf_token": info2["csrf_token"], "decision": "approved"},
        follow_redirects=False,
    )
    assert r_dec.status_code == 303
    assert cid1 not in r_dec.headers["location"]

    r_del = other.post(
        f"/dashboard/rewards/{task['id']}/delete",
        data={"csrf_token": info2["csrf_token"]},
        follow_redirects=False,
    )
    assert r_del.status_code == 303
    assert cid1 not in r_del.headers["location"]


def test_device_uninstall_enforces_totp_and_lockout(tmp_path: Path) -> None:
    client = make_server(tmp_path)
    info = login(client, *PARENT)
    cid = first_child_id(client)
    hdr = csrf_headers(info)
    code = create_enroll_code(client, info, cid)
    enr = client.post("/enroll", json={"code": code, "device_fingerprint": "fp-uninst"}).json()
    dev_hdr = {"Authorization": f"Bearer {enr['access_token']}"}

    # Bật TOTP cho phụ huynh
    secret = client.post("/auth/totp/setup", headers=hdr).json()["secret"]
    assert client.post("/auth/totp/enable", json={"totp_code": totp_code(secret)}, headers=hdr).status_code == 200

    # Gỡ cài đặt đúng mật khẩu nhưng THIẾU mã TOTP -> bị từ chối 403
    r_no_totp = client.post(
        "/device/uninstall",
        headers=dev_hdr,
        json={"parent_username": PARENT[0], "parent_password": PARENT[1]},
    )
    assert r_no_totp.status_code == 403

    # Cộng thêm 4 lần sai mật khẩu (tổng 5 lần sai gồm 1 lần thiếu TOTP) -> kích hoạt khóa tài khoản 15 phút (423)
    for _ in range(4):
        rate_limiter.reset()
        r_bad = client.post(
            "/device/uninstall",
            headers=dev_hdr,
            json={"parent_username": PARENT[0], "parent_password": "WrongPassword@2026", "totp_code": totp_code(secret)},
        )
        assert r_bad.status_code == 403
    rate_limiter.reset()
    r_locked = client.post(
        "/device/uninstall",
        headers=dev_hdr,
        json={"parent_username": PARENT[0], "parent_password": PARENT[1], "totp_code": totp_code(secret)},
    )
    assert r_locked.status_code == 423


def test_dashboard_csv_formula_injection_and_policy_form_fixes() -> None:
    demo = build_demo_context()

    # 1. CSV export chống formula injection (kể cả khoảng trắng đầu)
    malicious_report = {
        "daily_usage": [{"label": "=SUM(A1:A2)", "minutes": 10}],
        "top_apps": [{"subject": " +cmd|' /C calc'!A0", "minutes": 5}],
        "top_domains": [{"subject": "@evil.test", "count": 2}],
        "blocked_count": 1,
    }
    csv_out = export_weekly_report_csv("=HYPERLINK(\"http://evil\")", malicious_report)
    assert "'=HYPERLINK" in csv_out
    assert "'=SUM(A1:A2)" in csv_out
    assert "' +cmd|" in csv_out
    assert "'@evil.test" in csv_out

    # 2. parse_policy_form bảo toàn nhóm app tùy chỉnh thứ 3, từ chối limit="0", lọc subdomain NT6 & allowed overlap
    base_pol = dict(demo["policy"])
    base_pol["app_group_budgets"] = [
        *base_pol["app_group_budgets"],
        {"group_id": "creative", "label": "Sáng tạo", "daily_limit_min": 60, "exempt_from_daily_quota": False, "apps": []},
    ]
    form = {
        "age_group": "6-11",
        "daily_quota_weekday_min": "90",
        "daily_quota_weekend_min": "120",
        "schedule_matrix_7x48": json.dumps(default_schedule_matrix_7x48()),
        "blocked_categories": ["games"],
        "custom_blocked_domains": "sub.111.gov.vn.\nscratch.mit.edu\nblocked.test",
        "allowed_domains": "scratch.mit.edu",
        "blocked_apps_text": "",
        "app_group_budgets_submitted": "1",
        "study_limit_min": "",
        "study_exempt": "1",
        "study_apps_text": "scratch.exe",
        "games_limit_min": "45",
        "games_apps_text": "roblox.exe",
        "safesearch_enforced": "1",
        "lock_manual_dns": "1",
        "offline_grace_days": "3",
        "offline_fallback": "fail-open",
    }
    parsed = parse_policy_form(form, base_pol)
    assert parsed["custom_blocked_domains"] == ["blocked.test"]
    assert [g["group_id"] for g in parsed["app_group_budgets"]] == ["study", "games", "creative"]

    # games_limit_min="0" bị từ chối giống server 422
    with pytest.raises(ValueError):
        parse_policy_form({**form, "games_limit_min": "0"}, base_pol)

    # offline_grace_days ngoài [1, 30] hoặc age_group sai -> raise ValueError thay vì âm thầm clamp
    with pytest.raises(ValueError):
        parse_policy_form({**form, "offline_grace_days": "99"}, base_pol)
    with pytest.raises(ValueError):
        parse_policy_form({**form, "age_group": "invalid"}, base_pol)

    # 3. Render rewards.html & security.html thành công với nhãn tiếng Việt
    renderer = DashboardRenderer()
    ctx = {**demo, "csrf_token": "tok123", "user": "parent_demo", "role": "parent", "active_tab": "rewards"}
    rewards_html = renderer.render("rewards.html", ctx)
    assert "Đã giao" in rewards_html
    sec_html = renderer.render("security.html", {**ctx, "active_tab": "security"})
    assert "Tạo khóa bí mật TOTP mới" in sec_html


def test_admin_purge_rbac_audit_and_dark_mode_templates(tmp_path: Path) -> None:
    """Kiểm thử /dashboard/admin/purge (RBAC + audit hash chain) và giao diện Dark-Mode-safe."""
    client = make_server(tmp_path)
    parent_info = login(client, *PARENT)
    cid = first_child_id(client)
    code = create_enroll_code(client, parent_info, cid)
    enr = client.post("/enroll", json={"code": code, "device_fingerprint": "fp-purge-test"}).json()

    db = database.SessionLocal()
    try:
        old_ts = datetime.now(timezone.utc) - timedelta(days=100)
        new_ts = datetime.now(timezone.utc)
        db.add(
            Event(
                idempotency_key="idem_expired_100d",
                device_id=enr["device_id"],
                child_id=cid,
                ts=old_ts,
                type="blocked_domain",
                subject="old.example",
                duration_sec=0,
                policy_id="pol_test",
            )
        )
        db.add(
            Event(
                idempotency_key="idem_recent_today",
                device_id=enr["device_id"],
                child_id=cid,
                ts=new_ts,
                type="blocked_domain",
                subject="recent.example",
                duration_sec=0,
                policy_id="pol_test",
            )
        )
        db.commit()
    finally:
        db.close()

    # 1. Tài khoản Parent không được phép chạy tác vụ Admin Purge -> sự kiện 100 ngày vẫn còn nguyên
    r_parent = client.post(
        "/dashboard/admin/purge",
        data={"csrf_token": parent_info["csrf_token"]},
        follow_redirects=False,
    )
    assert r_parent.status_code == 303
    db = database.SessionLocal()
    try:
        assert db.query(Event).filter(Event.idempotency_key == "idem_expired_100d").first() is not None
    finally:
        db.close()

    # 2. Tài khoản Admin kiểm tra giao diện Dark-Mode-safe & chạy Admin Purge thành công
    admin_client = TestClient(client.app, base_url="https://testserver")
    admin_info = login(admin_client, *ADMIN)

    rep_html = admin_client.get("/dashboard/reports").text
    assert "/dashboard/admin/purge" in rep_html
    assert "var(--danger-soft)" in rep_html
    assert "var(--primary-soft)" in rep_html
    assert "#fffafa" not in rep_html
    assert "#f8fbff" not in rep_html

    pol_html = admin_client.get("/dashboard/policy").text
    assert "07:00–21:00" in pol_html

    r_admin = admin_client.post(
        "/dashboard/admin/purge",
        data={"csrf_token": admin_info["csrf_token"]},
        follow_redirects=False,
    )
    assert r_admin.status_code == 303

    db = database.SessionLocal()
    try:
        assert db.query(Event).filter(Event.idempotency_key == "idem_expired_100d").first() is None
        assert db.query(Event).filter(Event.idempotency_key == "idem_recent_today").first() is not None
        actions = [row.action for row in db.query(AuditLog).all()]
        assert "retention_purge_manual" in actions
        assert verify_audit_chain(db)["valid"] is True
    finally:
        db.close()


def test_totp_single_use_blocks_cross_endpoint_replay_on_disable_and_uninstall(tmp_path: Path) -> None:
    """Mã TOTP đã dùng để đăng nhập không được phép phát lại để tắt 2FA hoặc gỡ cài đặt Agent."""
    client = make_server(tmp_path)
    info = login(client, *PARENT)
    cid = first_child_id(client)
    hdr = csrf_headers(info)
    code_enr = create_enroll_code(client, info, cid)
    enr = client.post("/enroll", json={"code": code_enr, "device_fingerprint": "fp-totp-cross"}).json()
    dev_hdr = {"Authorization": f"Bearer {enr['access_token']}"}

    secret = client.post("/auth/totp/setup", headers=hdr).json()["secret"]
    now_ts = time.time()
    enable_otp = totp_code(secret, for_time=now_ts - 30)
    otp = totp_code(secret, for_time=now_ts)
    assert client.post("/auth/totp/enable", json={"totp_code": enable_otp}, headers=hdr).status_code == 200

    # Đăng xuất rồi đăng nhập bằng mã otp hiện tại -> tiêu thụ (consume) bước thời gian TOTP này
    client.post("/auth/logout", headers=hdr)
    pre_csrf = client.get("/auth/csrf").json()["csrf_token"]
    r_login = client.post(
        "/auth/login",
        json={"username": PARENT[0], "password": PARENT[1], "totp_code": otp, "csrf_token": pre_csrf},
    )
    assert r_login.status_code == 200
    hdr_logged = csrf_headers(r_login.json())

    # Phát lại chính mã otp vừa đăng nhập để tắt 2FA hoặc gỡ cài đặt trong cùng khung 30s -> bị từ chối 403!
    r_disable_replay = client.post(
        "/auth/totp/disable",
        headers=hdr_logged,
        json={"password": PARENT[1], "totp_code": otp},
    )
    assert r_disable_replay.status_code == 403

    r_uninst_replay = client.post(
        "/device/uninstall",
        headers=dev_hdr,
        json={"parent_username": PARENT[0], "parent_password": PARENT[1], "totp_code": otp},
    )
    assert r_uninst_replay.status_code == 403


def test_totp_enable_consumes_step_and_lockout_audits_on_disable_and_uninstall(tmp_path: Path) -> None:
    """Bật 2FA phải tiêu thụ luôn OTP kích hoạt; sai mật khẩu tắt 2FA & sai TOTP gỡ cài đặt đều khóa + ghi audit."""
    client = make_server(tmp_path)
    info = login(client, *PARENT)
    cid = first_child_id(client)
    hdr = csrf_headers(info)
    code_enr = create_enroll_code(client, info, cid)
    enr = client.post("/enroll", json={"code": code_enr, "device_fingerprint": "fp-totp-lock"}).json()
    dev_hdr = {"Authorization": f"Bearer {enr['access_token']}"}

    secret = client.post("/auth/totp/setup", headers=hdr).json()["secret"]
    now_ts = time.time()
    enable_otp = totp_code(secret, for_time=now_ts)
    assert client.post("/auth/totp/enable", json={"totp_code": enable_otp}, headers=hdr).status_code == 200

    # Phát lại ngay mã OTP vừa dùng để bật 2FA vào /auth/totp/disable -> bị từ chối 403
    r_rep = client.post(
        "/auth/totp/disable",
        headers=hdr,
        json={"password": PARENT[1], "totp_code": enable_otp},
    )
    assert r_rep.status_code == 403

    # 4 lần sai mật khẩu nữa trên /auth/totp/disable (tổng 5 lần sai) -> khóa tài khoản 423 & ghi account_locked
    for _ in range(4):
        rate_limiter.reset()
        r_bad = client.post(
            "/auth/totp/disable",
            headers=hdr,
            json={"password": "WrongPassword@2026", "totp_code": "111111"},
        )
        assert r_bad.status_code == 403
    rate_limiter.reset()
    r_locked = client.post(
        "/auth/totp/disable",
        headers=hdr,
        json={"password": PARENT[1], "totp_code": totp_code(secret, for_time=now_ts + 30)},
    )
    assert r_locked.status_code == 423

    db = database.SessionLocal()
    try:
        lock_audits = [row for row in db.query(AuditLog).all() if row.action == "account_locked"]
        assert len(lock_audits) >= 1
        # Mở khóa lại để kiểm tra riêng nhánh khóa do sai TOTP trên /device/uninstall
        u = db.query(User).filter(User.username == PARENT[0]).first()
        assert u is not None
        u.locked_until = None
        u.failed_login_count = 0
        db.commit()
    finally:
        db.close()

    for _ in range(5):
        rate_limiter.reset()
        r_bad_otp = client.post(
            "/device/uninstall",
            headers=dev_hdr,
            json={"parent_password": PARENT[1], "totp_code": "000000"},
        )
        assert r_bad_otp.status_code == 403

    db = database.SessionLocal()
    try:
        lock_audits = [row for row in db.query(AuditLog).all() if row.action == "account_locked"]
        assert len(lock_audits) >= 2
        assert verify_audit_chain(db)["valid"] is True
    finally:
        db.close()


def test_nt6_whitelist_exact_parity_across_dashboard_server_and_agent() -> None:
    """Danh sách 10 tên miền NT6 giữa Dashboard, Server và Agent phải đồng nhất 100%."""
    from app.services import PERMANENT_WHITELIST
    from dashboard.app_adapter import PERMANENT_NT6_WHITELIST
    from src.policy_enforcer import DEFAULT_PERMANENT_WHITELIST

    assert set(PERMANENT_NT6_WHITELIST) == set(PERMANENT_WHITELIST)
    assert set(PERMANENT_NT6_WHITELIST) == set(DEFAULT_PERMANENT_WHITELIST)
    assert len(PERMANENT_NT6_WHITELIST) == 10

    demo = build_demo_context()
    form = {
        "age_group": "6-11",
        "daily_quota_weekday_min": "90",
        "daily_quota_weekend_min": "120",
        "schedule_matrix_7x48": json.dumps(default_schedule_matrix_7x48()),
        "blocked_categories": ["games"],
        "custom_blocked_domains": "https://chinhphu.vn/tin-tuc\nhttps://Game.Example.COM:443/play",
        "allowed_domains": "https://Scratch.MIT.EDU/projects/1",
        "blocked_apps_text": "",
        "safesearch_enforced": "1",
        "offline_grace_days": "3",
        "offline_fallback": "fail-open",
    }
    parsed = parse_policy_form(form, demo["policy"])
    assert parsed["custom_blocked_domains"] == ["game.example.com"]
    assert parsed["allowed_domains"] == ["scratch.mit.edu"]
