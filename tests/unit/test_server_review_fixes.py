"""Test hồi quy cho các lỗi tìm được trong đợt rà soát server (TV2).

Mỗi test tương ứng một lỗi đã xác nhận: trước khi sửa, chúng trả về 500, rò rỉ thông tin
hoặc cho kết quả sai.
"""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path

from tests.server_testkit import (
    CHILD,
    PARENT,
    TestClient,
    create_enroll_code,
    csrf_headers,
    first_child_id,
    login,
    make_server,
)

from app import database  # noqa: E402
from app.models import DailyUsage, PendingCommand, User, utcnow  # noqa: E402


def _enroll(client: TestClient) -> tuple[TestClient, dict, str]:
    info = login(client, *PARENT)
    cid = first_child_id(client)
    code = create_enroll_code(client, info, cid)
    agent = TestClient(client.app, base_url="https://testserver")
    res = agent.post("/enroll", json={"code": code, "device_fingerprint": "fp-review"}).json()
    return agent, {"Authorization": f"Bearer {res['access_token']}"}, cid


# --------------------------------------------------------------------------- đăng nhập / CSRF
def test_non_ascii_csrf_token_is_403_not_500(tmp_path: Path) -> None:
    client = make_server(tmp_path)
    client.get("/login")
    r = client.post("/auth/login", data={"username": "x", "password": "y", "csrf_token": "é"},
                    follow_redirects=False)
    assert r.status_code == 303  # form → chuyển về /login?error=..., không 500
    info = login(client, *PARENT)
    assert info["status"] == 200
    r = client.post("/auth/logout", headers={"X-CSRF-Token": "ñ".encode("utf-8")})
    assert r.status_code == 403


def test_malformed_json_login_is_not_500(tmp_path: Path) -> None:
    client = make_server(tmp_path)
    pre = client.get("/auth/csrf").json()["csrf_token"]
    for body in ("[]", "null", "{bad"):
        r = client.post("/auth/login", content=body,
                        headers={"X-CSRF-Token": pre, "Content-Type": "application/json"})
        assert r.status_code == 401, (body, r.status_code)


def test_lockout_does_not_reveal_which_usernames_exist(tmp_path: Path) -> None:
    client = make_server(tmp_path)
    real = [login(client, PARENT[0], "sai-mat-khau-1")["status"] for _ in range(6)]
    fake = [login(client, "khong_ton_tai", "sai-mat-khau-1")["status"] for _ in range(6)]
    assert real == fake == [401] * 6
    # người biết đúng mật khẩu mới thấy thông báo tạm khóa
    assert login(client, *PARENT)["status"] == 423


# --------------------------------------------------------------------------- dashboard web
def test_parent_without_children_gets_onboarding_page_not_500(tmp_path: Path) -> None:
    client = make_server(tmp_path)
    from app.security import hash_password

    db = database.SessionLocal()
    db.add(User(username="parent_moi", password_hash=hash_password("ParentMoi@2026"), role="parent"))
    db.commit()
    db.close()
    login(client, "parent_moi", "ParentMoi@2026")
    for path in ("/dashboard", "/dashboard/policy", "/dashboard/requests", "/dashboard/reports"):
        r = client.get(path)
        assert r.status_code == 200 and "Chưa có hồ sơ trẻ" in r.text, path
    token = client.get("/dashboard").text.split('name="csrf_token" value="')[1].split('"')[0]
    r = client.post("/dashboard/children", data={"csrf_token": token, "display_name": "Bé Na",
                                                  "age_group": "6-11"}, follow_redirects=False)
    assert r.status_code == 303
    assert "Bé Na" in client.get(r.headers["location"]).text


def test_child_view_without_child_has_no_redirect_loop(tmp_path: Path) -> None:
    client = make_server(tmp_path)
    db = database.SessionLocal()
    u = db.query(User).filter(User.username == CHILD[0]).one()
    u.child_id = None
    db.commit()
    db.close()
    login(client, *CHILD)
    assert client.get("/child-view", follow_redirects=False).status_code == 403


# --------------------------------------------------------------------------- giao thức thiết bị
def test_heartbeat_rejects_nan_and_huge_numbers_with_422(tmp_path: Path) -> None:
    client = make_server(tmp_path)
    agent, auth, _ = _enroll(client)
    for body in ('{"agent_utc_ts": NaN}', '{"agent_utc_ts": 1e300}', '{"policy_version": 100000000000000000000}'):
        r = agent.post("/heartbeat", content=body, headers={**auth, "Content-Type": "application/json"})
        assert r.status_code == 422, (body, r.status_code)


def test_bad_event_ts_is_skipped_not_poisoning_the_batch(tmp_path: Path) -> None:
    client = make_server(tmp_path)
    agent, auth, _ = _enroll(client)
    good = {"idempotency_key": "evt-good-0001", "ts": utcnow().isoformat() + "Z", "type": "blocked_domain",
            "subject": "game.test", "duration_sec": 0, "policy_id": "p"}
    bad = [{**good, "idempotency_key": f"evt-bad-000{i}", "ts": ts}
           for i, ts in enumerate((1e20, 1e12, "9999-12-31T23:59:59-23:00"))]
    r = agent.post("/events", json={"events": [*bad, good]}, headers=auth)
    assert r.status_code == 200
    assert r.json()["accepted"] == 1 and r.json()["rejected"] == 3


def test_daily_usage_uses_agent_counter_day(tmp_path: Path) -> None:
    client = make_server(tmp_path)
    agent, auth, _ = _enroll(client)
    yesterday = (utcnow() - timedelta(days=1)).strftime("%Y-%m-%d")
    today = utcnow().strftime("%Y-%m-%d")
    agent.post("/heartbeat", json={"used_seconds_today": 7200, "usage_day": yesterday}, headers=auth)
    agent.post("/heartbeat", json={"used_seconds_today": 1800, "usage_day": today}, headers=auth)
    db = database.SessionLocal()
    rows = {d.day: d.used_seconds for d in db.query(DailyUsage).all()}
    db.close()
    assert rows == {yesterday: 7200, today: 1800}  # không "thừa kế" 2 giờ của hôm trước


def test_false_positive_approval_really_unblocks_subdomain(tmp_path: Path) -> None:
    client = make_server(tmp_path)
    agent, auth, cid = _enroll(client)
    info = login(client, *PARENT)
    client.put(f"/policies/{cid}", json={"custom_blocked_domains": ["tratu.soha.vn"]}, headers=csrf_headers(info))
    r = agent.post("/device/requests", json={"kind": "false_positive", "subject": "https://tratu.soha.vn/x"},
                   headers=auth)
    assert r.status_code == 201
    rid = r.json()["id"]
    client.post(f"/requests/{rid}/decide", json={"decision": "approved"}, headers=csrf_headers(info))
    pol = agent.get("/policy", headers=auth).json()
    assert "tratu.soha.vn" in pol["allowed_domains"]
    assert "tratu.soha.vn" not in pol["custom_blocked_domains"]
    # tên miền không hợp lệ bị từ chối ngay khi tạo, không treo "pending" mãi
    assert agent.post("/device/requests", json={"kind": "false_positive", "subject": "localhost"},
                      headers=auth).status_code == 422


def test_wipe_command_survives_purge_until_delivered(tmp_path: Path) -> None:
    client = make_server(tmp_path)
    agent, auth, cid = _enroll(client)
    info = login(client, *PARENT)
    assert client.post(f"/children/{cid}/wipe", headers=csrf_headers(info)).status_code == 200
    from app.services import purge_expired

    db = database.SessionLocal()
    purge_expired(db, utcnow() + timedelta(days=8))
    assert db.query(PendingCommand).filter(PendingCommand.action == "WIPE_LOCAL_DATA").count() == 1
    from app.models import Device
    from app.services import take_pending_commands

    device = db.query(Device).filter(Device.child_id == cid).one()
    cmds = take_pending_commands(db, device)
    db.close()
    assert [c["action"] for c in cmds] == ["WIPE_LOCAL_DATA"]


# --------------------------------------------------------------------------- chính sách
def test_bad_policy_values_are_422_not_500(tmp_path: Path) -> None:
    client = make_server(tmp_path)
    info = login(client, *PARENT)
    cid = first_child_id(client)
    for change in ({"offline_grace_days": "abc"}, {"offline_grace_days": None},
                   {"schedule_matrix_7x48": [["x"] * 48] * 7}, {"safesearch_enforced": "maybe"}):
        r = client.put(f"/policies/{cid}", json=change, headers=csrf_headers(info))
        assert r.status_code == 422, (change, r.status_code)
    r = client.put(f"/policies/{cid}", json={"safesearch_enforced": "false"}, headers=csrf_headers(info))
    assert r.status_code == 200 and r.json()["safesearch_enforced"] is False


def test_undecryptable_field_does_not_break_pages(tmp_path: Path) -> None:
    client = make_server(tmp_path)
    info = login(client, *PARENT)
    from app.models import Child

    db = database.SessionLocal()
    child = db.query(Child).first()
    child.display_name_enc = "gcm1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"  # dữ liệu hỏng / sai khóa
    db.commit()
    db.close()
    assert info["status"] == 200
    assert client.get("/children").status_code == 200
    assert client.get("/dashboard").status_code == 200


def test_second_level_domain_knows_more_public_suffixes() -> None:
    from app.services import second_level_domain

    assert second_level_domain("www.storyweaver.org.in") == "storyweaver.org.in"
    assert second_level_domain("abc.github.io") == "abc.github.io"
    assert second_level_domain("m.tratu.soha.vn") == "soha.vn"


def test_legacy_policy_gets_f1_f2_defaults_and_group_usage_uses_local_day(tmp_path: Path) -> None:
    import json
    from app.models import Policy
    from app.services import local_day

    client = make_server(tmp_path)
    agent, auth, cid = _enroll(client)

    db = database.SessionLocal()
    pol = db.query(Policy).filter(Policy.child_id == cid).first()
    body = json.loads(pol.body_json)
    body.pop("app_group_budgets", None)
    body.pop("lock_manual_dns", None)
    pol.body_json = json.dumps(body)
    db.commit()
    db.close()

    fetched = agent.get("/policy", headers=auth).json()
    assert fetched["lock_manual_dns"] is True
    assert [g["group_id"] for g in fetched["app_group_budgets"]] == ["study", "games"]

    agent.post(
        "/heartbeat",
        json={"used_seconds_today": 1800, "usage_day": local_day(), "app_group_usage": {"games": 1800}},
        headers=auth,
    )
    login(client, *PARENT)
    rep = client.get(f"/reports/summary?child_id={cid}").json()
    games = {g["group_id"]: g for g in rep["app_group_usage"]}["games"]
    assert games["used_minutes"] == 30 and games["remaining_minutes"] == 15


def test_today_used_minutes_and_heartbeat_fallback_use_local_day(tmp_path: Path, monkeypatch) -> None:
    """Giả lập 02:00 sáng giờ VN (19:00 UTC hôm trước): không đọc nhầm tổng ngày hôm qua."""
    from datetime import datetime
    import app.routers.events as events_router
    import app.services as services_mod
    from app.models import Device

    client = make_server(tmp_path)
    agent, auth, cid = _enroll(client)

    fake_utc = datetime(2026, 12, 19, 19, 0, 0)  # 02:00 sáng 20/12 giờ VN (UTC+7)
    monkeypatch.setattr(services_mod, "utcnow", lambda: fake_utc)
    monkeypatch.setattr(events_router, "utcnow", lambda: fake_utc)

    assert services_mod.usage_day() == "2026-12-20"

    db = database.SessionLocal()
    dev_id = db.query(Device).filter(Device.child_id == cid).first().id
    db.add(DailyUsage(child_id=cid, device_id=dev_id, day="2026-12-19", used_seconds=90 * 60))
    db.commit()
    db.close()

    # Heartbeat không gửi usage_day -> phải fallback về ngày địa phương 2026-12-20
    r = agent.post("/heartbeat", json={"used_seconds_today": 15 * 60}, headers=auth)
    assert r.status_code == 200

    db = database.SessionLocal()
    rows = {d.day: d.used_seconds for d in db.query(DailyUsage).filter(DailyUsage.child_id == cid).all()}
    assert rows == {"2026-12-19": 5400, "2026-12-20": 900}
    assert services_mod.today_used_minutes(db, cid) == 15
    db.close()

    login(client, *PARENT)
    children = client.get("/children").json()["children"]
    child_row = next(c for c in children if c["child_id"] == cid)
    assert child_row["used_minutes"] == 15

    rep = client.get(f"/reports/summary?child_id={cid}&days=7").json()
    daily = {d["date"]: d["minutes"] for d in rep["daily_usage"]}
    assert daily["2026-12-20"] == 15
    assert daily["2026-12-19"] == 90


def test_dashboard_policy_3min_allowlists_uncategorized_and_add_child(tmp_path: Path) -> None:
    import json
    from dashboard.app_adapter import default_schedule_matrix_7x48

    client = make_server(tmp_path)
    _, _, cid = _enroll(client)
    info = login(client, *PARENT)
    csrf = info["csrf_token"]

    # Phụ huynh đã có sẵn hồ sơ trẻ vẫn thấy form thêm bé trên /dashboard và tạo thêm được bé mới
    before_count = len(client.get("/children").json()["children"])
    assert before_count >= 1
    dash = client.get("/dashboard")
    assert dash.status_code == 200
    assert 'action="/dashboard/children"' in dash.text
    r_add = client.post(
        "/dashboard/children",
        data={"csrf_token": csrf, "display_name": "Bé Na", "age_group": "6-11"},
        follow_redirects=False,
    )
    assert r_add.status_code == 303 and "child_id=" in r_add.headers["location"]
    after_children = client.get("/children").json()["children"]
    assert len(after_children) == before_count + 1
    assert any(c["name"] == "Bé Na" for c in after_children)

    # Lưu chính sách qua form web với quota 3 phút, uncategorized, allowed_domains và allowed_apps
    r_pol = client.post(
        "/dashboard/policy",
        data={
            "csrf_token": csrf,
            "child_id": cid,
            "age_group": "6-11",
            "daily_quota_weekday_min": "3",
            "daily_quota_weekend_min": "0",
            "schedule_matrix_7x48": json.dumps(default_schedule_matrix_7x48()),
            "blocked_categories": ["social", "uncategorized"],
            "custom_blocked_domains": "example-game.test",
            "allowed_domains": "scratch.mit.edu",
            "blocked_apps_text": "",
            "allowed_apps_text": "scratch.exe",
            "app_group_budgets_submitted": "1",
            "study_limit_min": "",
            "study_exempt": "1",
            "study_apps_text": "",
            "games_limit_min": "45",
            "games_apps_text": "",
            "safesearch_enforced": "1",
            "lock_manual_dns": "1",
            "offline_grace_days": "3",
            "offline_fallback": "fail-open",
        },
        follow_redirects=False,
    )
    assert r_pol.status_code == 303
    pol = client.get(f"/policies/{cid}").json()
    assert pol["daily_quota_weekday_min"] == 3
    assert pol["daily_quota_weekend_min"] == 0
    assert "uncategorized" in pol["blocked_categories"]
    assert pol["allowed_domains"] == ["scratch.mit.edu"]
    assert pol["allowed_apps"] == [{"name": "scratch.exe", "sha256": ""}]


def test_docs_csp_allows_swagger_while_login_stays_strict(tmp_path: Path) -> None:
    client = make_server(tmp_path)
    r_docs = client.get("/docs")
    assert r_docs.status_code == 200
    assert "https://cdn.jsdelivr.net" in r_docs.headers["content-security-policy"]

    r_login = client.get("/login")
    assert r_login.status_code == 200
    login_csp = r_login.headers["content-security-policy"]
    assert "cdn.jsdelivr.net" not in login_csp
    assert "script-src 'self' 'unsafe-hashes'" in login_csp
    assert "'unsafe-inline'" not in login_csp.split("style-src")[0]


# --------------------------------------------------------------------------- 2FA (TOTP)
def _enable_totp(client: TestClient, info: dict) -> str:
    import time

    from app.security import totp_code

    secret = client.post("/auth/totp/setup", headers=csrf_headers(info)).json()["secret"]
    r = client.post(
        "/auth/totp/enable",
        json={"totp_code": totp_code(secret, for_time=time.time() - 30)},
        headers=csrf_headers(info),
    )
    assert r.status_code == 200, r.text
    return secret


def _login_with_totp(client: TestClient, code: str) -> int:
    fresh = TestClient(client.app, base_url="https://testserver")
    pre = fresh.get("/auth/csrf").json()["csrf_token"]
    return fresh.post("/auth/login", json={"username": PARENT[0], "password": PARENT[1], "totp_code": code},
                      headers={"X-CSRF-Token": pre}).status_code


def test_totp_setup_cannot_silently_disable_enabled_2fa(tmp_path: Path) -> None:
    """Lỗi cũ: gọi lại /auth/totp/setup khi 2FA đang bật sẽ TẮT 2FA mà không cần mật khẩu + mã."""
    client = make_server(tmp_path)
    info = login(client, *PARENT)
    _enable_totp(client, info)

    r = client.post("/auth/totp/setup", headers=csrf_headers(info))
    assert r.status_code == 409
    assert client.get("/auth/totp/status").json()["enabled"] is True  # 2FA vẫn bật

    # Đường web cũng không tắt được 2FA, chỉ hiện thông báo
    token = client.get("/dashboard/security").text.split('name="csrf-token" content="')[1].split('"')[0]
    r = client.post("/dashboard/security/totp/setup", data={"csrf_token": token}, follow_redirects=False)
    assert r.status_code == 303
    assert client.get("/auth/totp/status").json()["enabled"] is True


def test_totp_code_cannot_be_reused(tmp_path: Path) -> None:
    """Lỗi cũ: cùng một mã 6 số đăng nhập được nhiều lần trong ~90 giây."""
    import time

    from app.security import totp_code

    client = make_server(tmp_path)
    info = login(client, *PARENT)
    secret = _enable_totp(client, info)

    code = totp_code(secret)
    assert _login_with_totp(client, code) == 200
    assert _login_with_totp(client, code) == 401  # kẻ nhìn trộm dùng lại mã → bị từ chối
    # Mã của chu kỳ 30 giây kế tiếp vẫn đăng nhập được bình thường
    assert _login_with_totp(client, totp_code(secret, for_time=time.time() + 30)) == 200
