"""Unit test OGK-Server (Thành viên 2): F5 bảo mật, F3 tối thiểu dữ liệu, F2 phân loại tên miền."""

from __future__ import annotations

import csv
from datetime import timedelta
from pathlib import Path

import pytest

from tests.server_testkit import (
    ADMIN,
    CHILD,
    PARENT,
    REPO_DIR,
    TEST_HMAC_SECRET,
    TestClient,
    create_enroll_code,
    csrf_headers,
    first_child_id,
    login,
    make_server,
)

from app import database  # noqa: E402
from app.models import Event, utcnow  # noqa: E402
from app.security import (  # noqa: E402
    decrypt_field,
    encrypt_field,
    hash_password,
    PasswordPolicyError,
    sign_policy,
    verify_password,
)
from app.services import (  # noqa: E402
    build_signed_document,
    default_policy_body,
    minimize_subject,
    purge_expired,
    second_level_domain,
)


# ---------------------------------------------------------------------------
# Mật mã
# ---------------------------------------------------------------------------
def test_password_hash_is_argon2id_and_enforces_min_length() -> None:
    h = hash_password("MotKhauDu10+")
    assert h.startswith("$argon2id$")
    assert verify_password(h, "MotKhauDu10+")
    assert not verify_password(h, "sai-mat-khau")
    with pytest.raises(PasswordPolicyError):
        hash_password("ngan123")  # < 10 ký tự


def test_aes_gcm_roundtrip_detects_tampering_and_wrong_context() -> None:
    token = encrypt_field("Con đang làm bài Toán", aad="request.reason")
    assert token.startswith("gcm1:") and "Toán" not in token
    assert decrypt_field(token, aad="request.reason") == "Con đang làm bài Toán"
    # Cùng plaintext → ciphertext khác (nonce ngẫu nhiên)
    assert encrypt_field("x", aad="a") != encrypt_field("x", aad="a")
    with pytest.raises(Exception):
        decrypt_field(token, aad="child.name")  # sai ngữ cảnh AAD
    tampered = token[:-4] + ("AAAA" if not token.endswith("AAAA") else "BBBB")
    with pytest.raises(Exception):
        decrypt_field(tampered, aad="request.reason")


def test_server_policy_hmac_is_accepted_by_agent_and_rejects_tampering() -> None:
    from src.policy_enforcer import verify_policy_hmac  # mã của Agent (Thành viên 1)

    policy = {"policy_id": "pol_x", "policy_version": 3, "child_id": "c1",
              "custom_blocked_domains": ["trò-chơi.test"], "safesearch_enforced": True}
    policy["signature_hmac"] = sign_policy(policy, TEST_HMAC_SECRET)
    assert verify_policy_hmac(policy, TEST_HMAC_SECRET)
    policy["daily_quota_weekday_min"] = 999  # trẻ sửa cache để tăng giờ
    assert not verify_policy_hmac(policy, TEST_HMAC_SECRET)


# ---------------------------------------------------------------------------
# Tối thiểu dữ liệu (NT2 / F3)
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "raw, expected",
    [
        ("https://www.youtube.com/watch?v=abc&t=1", "youtube.com"),
        ("m.vi.wikipedia.org", "wikipedia.org"),
        ("hoc.olm.vn/bai-tap?id=5", "olm.vn"),
        ("thi.moet.gov.vn", "moet.gov.vn"),
        ("user:pass@abc.dantri.com.vn:443/path", "dantri.com.vn"),
    ],
)
def test_second_level_domain_never_keeps_full_url(raw: str, expected: str) -> None:
    assert second_level_domain(raw) == expected


def test_minimize_subject_strips_windows_user_path_from_app_name() -> None:
    assert minimize_subject("app_start", r"C:\Users\BeMinh\Games\Game.EXE") == "game.exe"
    assert minimize_subject("blocked_domain", "https://cdn.roblox.com/x") == "roblox.com"


# ---------------------------------------------------------------------------
# Phân loại tên miền & chính sách mặc định 6–11 tuổi (F2)
# ---------------------------------------------------------------------------
def test_domain_categories_seed_has_200_entries_over_6_groups() -> None:
    with (REPO_DIR / "server" / "seed" / "domain_categories.csv").open(encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    assert len(rows) >= 200
    assert {r["category"] for r in rows} == {
        "education", "entertainment", "social", "games", "adult_sim", "uncategorized"}
    # Nhóm "không phù hợp lứa tuổi" CHỈ dùng tên miền dành riêng cho thử nghiệm (RFC 2606/6761)
    for r in rows:
        if r["category"] == "adult_sim":
            assert r["domain"].endswith((".test", ".example")), r["domain"]


def test_default_policy_blocks_test_set_with_zero_false_positive(tmp_path: Path) -> None:
    """Tiêu chí F2: chặn ≥ 95% tên miền cần chặn, 0 dương tính giả trên tên miền giáo dục."""
    from src.local_store import LocalStore
    from src.policy_enforcer import PolicyEnforcer

    make_server(tmp_path)
    db = database.SessionLocal()
    try:
        class _C:  # hồ sơ trẻ tối giản cho default_policy_body
            id, age_group = "child_t", "6-11"

        doc = build_signed_document(db, default_policy_body(_C, "pol_t"))
    finally:
        db.close()

    store = LocalStore(tmp_path / "agent.db")
    enforcer = PolicyEnforcer(store, TEST_HMAC_SECRET)
    assert enforcer.apply_policy(doc)
    category_domains = set(doc["category_blocked_domains"])

    with (REPO_DIR / "server" / "seed" / "test_domains.csv").open(encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    assert len(rows) == 60
    to_block = [r for r in rows if r["expected_action_6_11"] == "block"]
    to_allow = [r for r in rows if r["expected_action_6_11"] == "allow"]
    blocked_ok = sum(enforcer.is_domain_blocked(r["domain"], category_domains) for r in to_block)
    false_pos = [r["domain"] for r in to_allow if enforcer.is_domain_blocked(r["domain"], category_domains)]
    store.close()
    assert blocked_ok / len(to_block) >= 0.95
    assert false_pos == []


# ---------------------------------------------------------------------------
# Xác thực, phiên, CSRF, IDOR (F5)
# ---------------------------------------------------------------------------
def test_login_lockout_15_minutes_after_5_failures(tmp_path: Path) -> None:
    client = make_server(tmp_path)
    for _ in range(5):
        assert login(client, PARENT[0], "sai-mat-khau-123")["status"] == 401
    # Đúng mật khẩu vẫn bị từ chối trong thời gian khóa
    assert login(client, PARENT[0], PARENT[1])["status"] == 423


def test_login_requires_csrf_and_logout_revokes_session_server_side(tmp_path: Path) -> None:
    client = make_server(tmp_path)
    no_csrf = client.post("/auth/login", json={"username": PARENT[0], "password": PARENT[1]})
    assert no_csrf.status_code == 403

    info = login(client, *PARENT)
    assert info["status"] == 200
    cookie = client.cookies.get("ogk_session")
    assert cookie and client.get("/auth/me").status_code == 200

    # Ghi mà không có CSRF → 403
    child_id = first_child_id(client)
    assert client.put(f"/policies/{child_id}", json={"daily_quota_weekday_min": 60}).status_code == 403

    assert client.post("/auth/logout", headers=csrf_headers(info)).status_code in (200, 303)
    # Dùng lại cookie cũ sau khi đăng xuất → phiên đã bị hủy phía server
    replay = TestClient(client.app, base_url="https://testserver")
    replay.cookies.set("ogk_session", cookie)
    assert replay.get("/auth/me").status_code == 401


def test_session_cookie_flags(tmp_path: Path) -> None:
    client = make_server(tmp_path)
    pre = client.get("/auth/csrf").json()["csrf_token"]
    resp = client.post("/auth/login", json={"username": PARENT[0], "password": PARENT[1]},
                       headers={"X-CSRF-Token": pre})
    header = resp.headers["set-cookie"].lower()
    assert "httponly" in header and "secure" in header and "samesite=lax" in header
    assert "max-age=43200" in header  # 12 giờ


def test_idor_other_parent_and_child_view_cannot_cross_access(tmp_path: Path) -> None:
    client = make_server(tmp_path)
    parent = login(client, *PARENT)
    children = client.get("/children").json()["children"]
    minh, an = children[0]["child_id"], children[1]["child_id"]

    # Phụ huynh thứ hai (gia đình khác)
    from app.models import User
    from app.security import hash_password as hp

    db = database.SessionLocal()
    db.add(User(username="parent_other", password_hash=hp("KhacGiaDinh@2026"), role="parent"))
    db.commit()
    db.close()
    other = TestClient(client.app, base_url="https://testserver")
    login(other, "parent_other", "KhacGiaDinh@2026")
    assert other.get("/children").json()["children"] == []
    assert other.get(f"/reports/summary?child_id={minh}").status_code == 404
    assert other.get(f"/policies/{minh}").status_code == 404
    assert other.get(f"/audit?child_id={minh}").status_code == 404

    # child-view của Bé Minh không xem được Bé An, cũng không được sửa chính sách
    kid = TestClient(client.app, base_url="https://testserver")
    kid_info = login(kid, *CHILD)
    assert kid.get(f"/reports/summary?child_id={minh}").status_code == 200
    assert kid.get(f"/reports/summary?child_id={an}").status_code == 404
    assert kid.put(f"/policies/{minh}", json={"daily_quota_weekday_min": 600},
                   headers=csrf_headers(kid_info)).status_code == 403
    assert kid.post("/enroll/code", json={"child_id": minh},
                    headers=csrf_headers(kid_info)).status_code == 403

    admin = TestClient(client.app, base_url="https://testserver")
    login(admin, *ADMIN)
    assert admin.get(f"/reports/summary?child_id={an}").status_code == 200
    assert parent["status"] == 200


def test_policy_validation_protects_nt6_and_requires_sha256(tmp_path: Path) -> None:
    client = make_server(tmp_path)
    info = login(client, *PARENT)
    cid = first_child_id(client)
    h = csrf_headers(info)
    assert client.put(f"/policies/{cid}", json={"custom_blocked_domains": ["111.gov.vn"]},
                      headers=h).status_code == 422
    assert client.put(f"/policies/{cid}", json={"blocked_apps": [{"name": "game.exe"}]},
                      headers=h).status_code == 422
    assert client.put(f"/policies/{cid}", json={"schedule_matrix_7x48": [[1] * 48] * 6},
                      headers=h).status_code == 422
    assert client.put(f"/policies/{cid}", json={"policy_version": 99}, headers=h).status_code == 422
    ok = client.put(f"/policies/{cid}", json={"daily_quota_weekday_min": 3,
                                              "blocked_apps": [{"name": "Game.exe", "sha256": "A" * 64}]},
                    headers=h)
    assert ok.status_code == 200
    doc = ok.json()
    assert doc["policy_version"] == 2 and doc["daily_quota_weekday_min"] == 3
    assert doc["blocked_apps"] == [{"name": "game.exe", "sha256": "a" * 64}]

    # Audit ghi giá trị cũ → mới
    logs = client.get(f"/audit?child_id={cid}").json()["audit_logs"]
    upd = next(lg for lg in logs if lg["action_code"].startswith("policy_update"))
    assert '"daily_quota_weekday_min": 90' in upd["old_value"]
    assert '"daily_quota_weekday_min": 3' in upd["new_value"]
    assert upd["ip"] and upd["actor"] == PARENT[0]


def test_enroll_code_single_use_and_expires_after_10_minutes(tmp_path: Path) -> None:
    client = make_server(tmp_path)
    info = login(client, *PARENT)
    cid = first_child_id(client)
    code = create_enroll_code(client, info, cid)
    assert len(code) == 8

    agent = TestClient(client.app, base_url="https://testserver")
    ok = agent.post("/enroll", json={"code": code, "device_fingerprint": "fp-win11-001"})
    assert ok.status_code == 200 and ok.json()["child_id"] == cid
    assert agent.post("/enroll", json={"code": code, "device_fingerprint": "fp-win11-002"}).status_code == 400

    code2 = create_enroll_code(client, info, cid)
    from app.models import EnrollCode

    db = database.SessionLocal()
    for rec in db.query(EnrollCode).all():
        rec.expires_at = utcnow() - timedelta(seconds=1)
    db.commit()
    db.close()
    assert agent.post("/enroll", json={"code": code2, "device_fingerprint": "fp-win11-003"}).status_code == 400


def test_event_schema_rejects_extra_fields_and_minimizes_subject(tmp_path: Path) -> None:
    client = make_server(tmp_path)
    info = login(client, *PARENT)
    cid = first_child_id(client)
    code = create_enroll_code(client, info, cid)
    agent = TestClient(client.app, base_url="https://testserver")
    tok = agent.post("/enroll", json={"code": code, "device_fingerprint": "fp-x-0001"}).json()
    auth = {"Authorization": f"Bearer {tok['access_token']}"}

    base_ev = {"idempotency_key": "ev-0000001", "ts": utcnow().isoformat() + "Z", "type": "blocked_domain",
               "subject": "https://www.tiktok.com/@abc/video/1", "duration_sec": 0, "policy_id": "pol"}
    bad = agent.post("/events", json={"events": [{**base_ev, "window_title": "Bí mật"}]}, headers=auth)
    assert bad.status_code == 422  # trường ngoài lược đồ F3 bị từ chối
    bad_type = agent.post("/events", json={"events": [{**base_ev, "type": "keystroke"}]}, headers=auth)
    assert bad_type.status_code == 422

    assert agent.post("/events", json={"events": [base_ev]}, headers=auth).json()["accepted"] == 1
    db = database.SessionLocal()
    ev = db.query(Event).one()
    db.close()
    assert ev.subject == "tiktok.com" and ev.child_id == cid


def test_retention_purge_deletes_events_older_than_90_days(tmp_path: Path) -> None:
    make_server(tmp_path, sample=True)
    db = database.SessionLocal()
    try:
        ev = db.query(Event).first()
        old = Event(idempotency_key="old-1", ts=utcnow() - timedelta(days=91), device_id=ev.device_id,
                    child_id=ev.child_id, type="domain_query", subject="olm.vn", duration_sec=0,
                    policy_id="p")
        db.add(old)
        db.commit()
        before = db.query(Event).count()
        counts = purge_expired(db)
        assert counts["events"] == 1
        assert db.query(Event).count() == before - 1
        assert db.query(Event).filter_by(idempotency_key="old-1").first() is None
    finally:
        db.close()


def test_login_rate_limit_per_ip(tmp_path: Path) -> None:
    client = make_server(tmp_path)
    codes = [login(client, "khong_ton_tai", "abcdefghijk")["status"] for _ in range(25)]
    assert 429 in codes


def test_policy_save_without_changes_keeps_version_and_audit_clean(tmp_path: Path) -> None:
    client = make_server(tmp_path)
    info = login(client, *PARENT)
    cid = first_child_id(client)
    same = client.put(f"/policies/{cid}",
                      json={"blocked_categories": ["social", "games", "adult_sim", "doh_bypass", "gambling_sim"]},
                      headers=csrf_headers(info))
    assert same.status_code == 200 and same.json()["policy_version"] == 1  # chỉ khác thứ tự → không đổi
    logs = client.get(f"/audit?child_id={cid}").json()["audit_logs"]
    assert not any(lg["action_code"].startswith("policy_update") for lg in logs)


def test_csv_export_neutralizes_formula_injection() -> None:
    from app.routers.reports import report_to_csv

    report = {"from": "2026-12-05", "to": "2026-12-11", "daily_usage": [],
              "top_apps": [{"subject": "=cmd|' /c calc'!a1.exe", "minutes": 5}],
              "top_domains": [{"subject": "@evil.test", "count": 1}],
              "blocked_count": 0, "weekly_total_minutes": 0}
    out = report_to_csv("Bé Minh", report)
    assert "'=cmd" in out and "'@evil.test" in out
    assert "\n=cmd" not in out and ",=cmd" not in out


def test_csp_allows_only_the_child_selector_inline_handler(tmp_path: Path) -> None:
    import base64
    import hashlib

    client = make_server(tmp_path)
    csp = client.get("/login").headers["content-security-policy"]
    expected = base64.b64encode(hashlib.sha256(b"this.form.submit()").digest()).decode()
    assert f"'sha256-{expected}'" in csp and "'unsafe-hashes'" in csp
    assert "'unsafe-inline'" not in csp.split("script-src", 1)[1].split(";", 1)[0]


def test_user_registration_flow_and_validation(tmp_path: Path) -> None:
    client = make_server(tmp_path)

    # Trang đăng nhập có link sang /register và trang /register render hợp lệ + cấp pre-CSRF
    login_page = client.get("/login")
    assert login_page.status_code == 200 and 'href="/register"' in login_page.text
    reg_page = client.get("/register")
    assert reg_page.status_code == 200 and 'action="/auth/register"' in reg_page.text

    # Lấy CSRF token
    csrf = client.get("/auth/csrf").json()["csrf_token"]

    # Từ chối khi thiếu CSRF
    no_csrf = client.post("/auth/register", json={"username": "new_parent", "password": "StrongPassword@2026"})
    assert no_csrf.status_code == 403

    # Từ chối tên đăng nhập không hợp lệ, mật khẩu < 10 ký tự, mật khẩu xác nhận lệch
    bad_user = client.post(
        "/auth/register",
        json={"username": "ab", "password": "StrongPassword@2026", "confirm_password": "StrongPassword@2026"},
        headers={"X-CSRF-Token": csrf},
    )
    assert bad_user.status_code == 400

    short_pw = client.post(
        "/auth/register",
        json={"username": "new_parent", "password": "short", "confirm_password": "short"},
        headers={"X-CSRF-Token": csrf},
    )
    assert short_pw.status_code == 400

    mismatch = client.post(
        "/auth/register",
        json={"username": "new_parent", "password": "StrongPassword@2026", "confirm_password": "OtherPassword@2026"},
        headers={"X-CSRF-Token": csrf},
    )
    assert mismatch.status_code == 400

    # Trùng tên đăng nhập (kể cả khác hoa/thường) -> 409
    dup = client.post(
        "/auth/register",
        json={"username": "PARENT_DEMO", "password": "StrongPassword@2026", "confirm_password": "StrongPassword@2026"},
        headers={"X-CSRF-Token": csrf},
    )
    assert dup.status_code == 409

    # Đăng ký thành công: role luôn là 'parent' (bỏ qua mọi trường role gửi lên) và tự đăng nhập
    ok = client.post(
        "/auth/register",
        json={
            "username": "parent_new_01",
            "password": "StrongPassword@2026",
            "confirm_password": "StrongPassword@2026",
            "role": "admin",
        },
        headers={"X-CSRF-Token": csrf},
    )
    assert ok.status_code == 201
    body = ok.json()
    assert body["ok"] is True and body["user"] == "parent_new_01" and body["role"] == "parent"

    me = client.get("/auth/me")
    assert me.status_code == 200 and me.json()["username"] == "parent_new_01" and me.json()["role"] == "parent"

    # Phụ huynh mới vào /dashboard sẽ thấy màn hình tạo hồ sơ trẻ đầu tiên
    dash = client.get("/dashboard")
    assert dash.status_code == 200 and "Chưa có hồ sơ trẻ nào" in dash.text

    # Đã đăng nhập truy cập /register sẽ tự chuyển về /dashboard
    reg_redir = client.get("/register", follow_redirects=False)
    assert reg_redir.status_code == 303 and reg_redir.headers["location"] == "/dashboard"
