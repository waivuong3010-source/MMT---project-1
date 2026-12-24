"""Kiểm thử tích hợp THẬT: OGK-Agent (SyncClient/LocalStore/PolicyEnforcer của TV1)
↔ OGK-Server (FastAPI của TV2) qua TestClient — không dùng server mô phỏng.

Kịch bản:
1. Ghép đôi → heartbeat → agent tải & xác minh HMAC chính sách → thu hồi thiết bị.
2. Phụ huynh đổi chính sách → agent nhận phiên bản mới ở heartbeat kế tiếp (< 60 s).
3. Lệnh khẩn qua WebSocket tới agent < 5 s; lệnh tồn khi ngoại tuyến giao qua heartbeat.
4. Ngoại tuyến → đệm sự kiện → đồng bộ lại 2 lần, server không đếm trùng (idempotency).
5. "Xóa toàn bộ dữ liệu của con tôi" xóa trên server và agent nhận WIPE_LOCAL_DATA.
6. Yêu cầu "Xin thêm giờ" của trẻ → phụ huynh duyệt → agent nhận ADD_15_MIN; trẻ thấy nhật ký.
7. Dashboard HTML: đăng nhập bằng form + CSRF, xem trang phụ huynh và trang trẻ.
"""

from __future__ import annotations

import re
import time
from pathlib import Path

from tests.server_testkit import (
    CHILD,
    PARENT,
    TEST_HMAC_SECRET,
    TestClient,
    create_enroll_code,
    csrf_headers,
    first_child_id,
    login,
    make_server,
)

from app import database  # noqa: E402
from app.models import Event  # noqa: E402
from src.local_store import LocalStore  # noqa: E402
from src.policy_enforcer import PolicyEnforcer  # noqa: E402
from src.sync_client import SyncClient  # noqa: E402


class _Env:
    def __init__(self, tmp_path: Path) -> None:
        self.server = make_server(tmp_path)
        self.parent = login(self.server, *PARENT)
        self.child_id = first_child_id(self.server)
        self.agent_http = TestClient(self.server.app, base_url="https://testserver")
        self.store = LocalStore(tmp_path / "agent_cache.db")
        self.enforcer = PolicyEnforcer(self.store, TEST_HMAC_SECRET)
        self.agent = SyncClient("https://testserver", self.store, self.enforcer, http_client=self.agent_http)

    def enroll(self) -> dict:
        code = create_enroll_code(self.server, self.parent, self.child_id)
        return self.agent.enroll(code, "fp-win11-lab-vm-01")

    def close(self) -> None:
        self.store.close()


def test_e2e_1_enroll_heartbeat_hmac_policy_and_revoke(tmp_path: Path) -> None:
    env = _Env(tmp_path)
    res = env.enroll()
    assert res["child_id"] == env.child_id and env.store.get_state("device_id") == res["device_id"]

    hb = env.agent.heartbeat(used_seconds_today=600, is_locked=False)
    assert hb["latest_policy_version"] == 1
    assert env.store.get_policy_version() == 1  # agent đã kéo policy & HMAC hợp lệ
    pol = env.enforcer.current_policy
    assert pol["child_id"] == env.child_id and "111.gov.vn" in pol["permanent_whitelist_domains"]
    assert env.enforcer.is_domain_blocked("www.tiktok.com", set(pol["category_blocked_domains"]))
    assert not env.enforcer.is_domain_blocked("olm.vn", set(pol["category_blocked_domains"]))

    # Phụ huynh gỡ thiết bị → token bị thu hồi
    revoke = env.server.post(f"/devices/{res['device_id']}/revoke", headers=csrf_headers(env.parent))
    assert revoke.status_code == 200
    assert env.agent_http.post("/heartbeat", json={}, headers=env.agent._auth_headers()).status_code == 401
    env.close()


def test_e2e_2_policy_change_reaches_agent_within_60s(tmp_path: Path) -> None:
    env = _Env(tmp_path)
    env.enroll()
    env.agent.heartbeat(0, False)
    t0 = time.monotonic()
    upd = env.server.put(f"/policies/{env.child_id}", json={"daily_quota_weekday_min": 3,
                                                            "custom_blocked_domains": ["example-game.test"]},
                         headers=csrf_headers(env.parent))
    assert upd.status_code == 200 and upd.json()["policy_version"] == 2
    env.agent.heartbeat(60, False)  # nhịp tim kế tiếp (≤ 60 s trong thực tế)
    elapsed = time.monotonic() - t0
    assert env.store.get_policy_version() == 2
    assert env.enforcer.current_policy["daily_quota_weekday_min"] == 3
    assert env.enforcer.is_domain_blocked("cdn.example-game.test")
    assert elapsed < 60
    env.close()


def test_e2e_3_websocket_emergency_command_under_5s(tmp_path: Path) -> None:
    env = _Env(tmp_path)
    res = env.enroll()
    dev = res["device_id"]
    with env.agent_http.websocket_connect("/commands", headers=env.agent._auth_headers()) as ws:
        t0 = time.monotonic()
        r = env.server.post(f"/commands/{dev}", json={"action": "LOCK_NOW"}, headers=csrf_headers(env.parent))
        assert r.status_code == 200 and r.json()["delivered"] is True
        msg = ws.receive_json()
        latency = time.monotonic() - t0
        assert msg["action"] == "LOCK_NOW" and latency < 5.0

    # Thiết bị ngoại tuyến (không có WS) → lệnh giao ở heartbeat, đúng 1 lần
    r2 = env.server.post(f"/commands/{dev}", json={"action": "ADD_15_MIN"}, headers=csrf_headers(env.parent))
    assert r2.json()["delivered"] is False
    hb = env.agent.heartbeat(0, False)
    assert [c["action"] for c in hb["pending_commands"]] == ["ADD_15_MIN"]
    assert env.agent.heartbeat(0, False)["pending_commands"] == []
    # Lệnh không hợp lệ bị từ chối
    bad = env.server.post(f"/commands/{dev}", json={"action": "FORMAT_C"}, headers=csrf_headers(env.parent))
    assert bad.status_code == 422
    env.close()


def test_e2e_4_offline_buffer_and_idempotent_sync(tmp_path: Path) -> None:
    env = _Env(tmp_path)
    res = env.enroll()
    env.agent.heartbeat(0, False)
    for i in range(3):
        env.store.enqueue_event({
            "idempotency_key": f"offline-ev-{i:03d}",
            "device_id": res["device_id"],
            "child_id": res["child_id"],
            "type": "blocked_domain",
            "subject": "www.roblox.com",
            "duration_sec": 0,
            "policy_id": res["policy_id"],
        })
    pending = env.store.get_pending_events()
    # Mạng chập chờn: lô đầu tới server nhưng agent không nhận được phản hồi → gửi lại
    first = env.agent_http.post("/events", json={"events": pending}, headers=env.agent._auth_headers()).json()
    assert first == {"ok": True, "accepted": 3, "duplicates": 0, "rejected": 0}
    assert env.agent.flush_events() == 3  # agent gửi lại cùng idempotency_key
    db = database.SessionLocal()
    try:
        assert db.query(Event).filter(Event.type == "blocked_domain").count() == 3
    finally:
        db.close()
    report = env.server.get(f"/reports/summary?child_id={env.child_id}").json()
    assert report["blocked_count"] == 3 and report["top_domains"][0]["subject"] == "roblox.com"
    env.close()


def test_e2e_5_wipe_all_child_data_server_and_agent(tmp_path: Path) -> None:
    env = _Env(tmp_path)
    res = env.enroll()
    env.agent.heartbeat(900, False)
    env.store.enqueue_event({"idempotency_key": "wipe-ev-1", "device_id": res["device_id"],
                             "child_id": res["child_id"], "type": "app_stop", "subject": "scratch.exe",
                             "duration_sec": 300, "policy_id": res["policy_id"]})
    env.agent.flush_events()

    r = env.server.post(f"/children/{env.child_id}/wipe", headers=csrf_headers(env.parent))
    assert r.status_code == 200 and r.json()["deleted"]["events"] >= 1
    report = env.server.get(f"/reports/summary?child_id={env.child_id}").json()
    assert report["top_apps"] == [] and report["weekly_total_minutes"] == 0

    hb = env.agent.heartbeat(0, False)
    actions = [c["action"] for c in hb["pending_commands"]]
    assert "WIPE_LOCAL_DATA" in actions
    env.store.wipe_all()  # AgentCoordinator.handle_remote_command thực hiện đúng thao tác này
    assert env.store.get_pending_events() == [] and env.store.get_policy() is None
    # Audit ghi nhận việc xóa (không chứa dữ liệu của trẻ)
    logs = env.server.get(f"/audit?child_id={env.child_id}").json()["audit_logs"]
    assert any(lg["action_code"] == "child_data_wiped" for lg in logs)
    env.close()


def test_e2e_6_child_extra_time_request_approved_and_transparent(tmp_path: Path) -> None:
    env = _Env(tmp_path)
    env.enroll()
    auth = env.agent._auth_headers()
    req = env.agent_http.post("/device/requests", json={"kind": "extra_time", "requested_minutes": 30,
                                                         "reason": "Con làm nốt bài Toán"}, headers=auth)
    assert req.status_code == 201
    req_id = req.json()["id"]

    pending = env.server.get(f"/requests?child_id={env.child_id}&status=pending").json()["requests"]
    assert pending[0]["reason"] == "Con làm nốt bài Toán"
    dec = env.server.post(f"/requests/{req_id}/decide", json={"decision": "approved", "note": "Ba đồng ý nhé"},
                          headers=csrf_headers(env.parent))
    assert dec.status_code == 200 and dec.json()["effects"]["granted_minutes"] == 30

    hb = env.agent.heartbeat(0, False)
    assert [c["action"] for c in hb["pending_commands"]] == ["ADD_15_MIN", "ADD_15_MIN"]
    mine = env.agent_http.get("/device/requests", headers=auth).json()["requests"]
    assert mine[0]["status"] == "approved" and mine[0]["parent_note"] == "Ba đồng ý nhé"

    kid = TestClient(env.server.app, base_url="https://testserver")
    login(kid, *CHILD)
    kid_logs = kid.get("/audit").json()["audit_logs"]
    assert any(lg["action_code"] == "request_approved" for lg in kid_logs)
    assert all(lg["ip"] is None for lg in kid_logs)
    assert not any(lg["action_code"] == "login" for lg in kid_logs)
    env.close()


def test_e2e_7_dashboard_html_login_and_pages(tmp_path: Path) -> None:
    client = make_server(tmp_path, sample=True)
    page = client.get("/login")
    token = re.search(r'name="csrf_token" value="([^"]+)"', page.text).group(1)
    r = client.post("/auth/login", data={"username": PARENT[0], "password": PARENT[1], "csrf_token": token},
                    follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/dashboard"
    dash = client.get("/dashboard")
    assert dash.status_code == 200 and "Bé Minh" in dash.text
    for path in ("/dashboard/policy", "/dashboard/requests", "/dashboard/reports", "/child-view"):
        assert client.get(path).status_code == 200, path
    csv_resp = client.get("/dashboard/reports/export.csv")
    assert csv_resp.status_code == 200 and "DailyUsage" in csv_resp.text

    # Form POST thiếu CSRF bị từ chối
    cid = first_child_id(client)
    assert client.post("/dashboard/enroll/code", data={"child_id": cid}).status_code == 403
    session_csrf = re.search(r'name="csrf-token" content="([^"]+)"', dash.text).group(1)
    ok = client.post("/dashboard/enroll/code", data={"child_id": cid, "csrf_token": session_csrf})
    assert ok.status_code == 200 and re.search(r'enroll-code-box">([A-Z0-9]{8})<', ok.text)


def test_e2e_8_app_group_budgets_and_lock_manual_dns_sync(tmp_path: Path) -> None:
    env = _Env(tmp_path)
    env.enroll()
    upd = env.server.put(
        f"/policies/{env.child_id}",
        json={
            "lock_manual_dns": True,
            "app_group_budgets": [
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
                    "apps": [{"name": "game.exe", "sha256": "a" * 64}],
                },
            ],
        },
        headers=csrf_headers(env.parent),
    )
    assert upd.status_code == 200
    # Agent đồng bộ policy và gửi 2 bộ đếm nhóm độc lập lên server qua heartbeat
    env.agent.heartbeat(
        used_seconds_today=1200,
        is_locked=False,
        app_group_usage={"study": 3600, "games": 1200},
    )
    assert env.enforcer.should_lock_manual_dns() is True
    assert env.enforcer.match_app_group("renamed.exe", "a" * 64)["group_id"] == "games"

    report = env.server.get(f"/reports/summary?child_id={env.child_id}").json()
    groups = {g["group_id"]: g for g in report["app_group_usage"]}
    assert groups["study"]["used_minutes"] == 60 and groups["study"]["limit_minutes"] is None
    assert groups["games"]["used_minutes"] == 20 and groups["games"]["limit_minutes"] == 45
    assert groups["games"]["remaining_minutes"] == 25

    # Trẻ (child-view) xem cùng số liệu và dashboard policy hiển thị đủ
    kid = TestClient(env.server.app, base_url="https://testserver")
    login(kid, *CHILD)
    kid_report = kid.get(f"/reports/summary?child_id={env.child_id}").json()
    assert kid_report["app_group_usage"] == report["app_group_usage"]
    assert "Học tập" in env.server.get(f"/dashboard/policy?child_id={env.child_id}").text
    env.close()


def test_e2e_9_wipe_preserves_enrollment_and_resyncs_cleanly(tmp_path: Path) -> None:
    """User Bug #1: WIPE_LOCAL_DATA xóa sạch lịch sử/cache trẻ nhưng KHÔNG xóa trạng thái ghép đôi."""
    from src.service import AgentCoordinator

    env = _Env(tmp_path)
    res = env.enroll()
    env.agent.heartbeat(900, False)
    assert env.store.get_policy_version() == 1

    env.store.set_state("dns_backup_v1", '{"Wi-Fi":{"mode":"dhcp"}}')
    env.store.set_state("used_seconds_today", "600")
    env.store.enqueue_event({
        "idempotency_key": "wipe-keep-enroll-1",
        "device_id": res["device_id"],
        "child_id": res["child_id"],
        "type": "app_stop",
        "subject": "scratch.exe",
        "duration_sec": 300,
        "policy_id": res["policy_id"],
    })
    env.store.add_audit_log("test_event", "before wipe")

    # Phụ huynh bấm Xóa dữ liệu trẻ trên Server -> đẩy lệnh WIPE_LOCAL_DATA
    r = env.server.post(f"/children/{env.child_id}/wipe", headers=csrf_headers(env.parent))
    assert r.status_code == 200
    hb = env.agent.heartbeat(0, False)
    wipe_cmds = [c for c in hb["pending_commands"] if c["action"] == "WIPE_LOCAL_DATA"]
    assert len(wipe_cmds) == 1

    # Chạy đúng handler thật của AgentCoordinator
    coord = AgentCoordinator(
        store=env.store,
        enforcer=env.enforcer,
        sync_client=env.agent,
        ipc_port=0,
        enable_dns=False,
        enable_ws=False,
        enable_http_proxy=False,
        enable_network_dns_guard=False,
    )
    coord.handle_remote_command(wipe_cmds[0])

    # Dữ liệu hoạt động & cache policy đã bị xóa sạch
    assert env.store.get_policy() is None
    assert env.enforcer.current_policy is None
    assert env.store.get_pending_events() == []
    assert env.store.get_recent_audit_logs() == []
    assert env.store.get_state("used_seconds_today") in (None, "0")

    # NHƯNG ghép đôi, token, hmac_secret và bản sao lưu DNS vẫn nguyên vẹn!
    assert env.store.get_state("device_id") == res["device_id"]
    assert env.store.get_state("child_id") == res["child_id"]
    assert env.store.get_state("access_token") == res["access_token"]
    assert env.store.get_state("refresh_token") == res["refresh_token"]
    assert env.store.get_state("hmac_secret") == TEST_HMAC_SECRET
    assert env.store.get_state("dns_backup_v1") == '{"Wi-Fi":{"mode":"dhcp"}}'

    # Nhịp đồng bộ tiếp theo hoạt động bình thường KHÔNG cần ghép đôi lại!
    hb2 = env.agent.heartbeat(0, False)
    assert hb2["latest_policy_version"] == 1
    assert env.store.get_policy_version() == 1
    assert env.enforcer.current_policy is not None
    env.close()


def test_e2e_10_reenroll_different_child_clears_old_policy_cache(tmp_path: Path) -> None:
    """User Bug #2: Ghép đôi lại sang trẻ khác phải xóa sạch cache chính sách/sự kiện của trẻ cũ."""
    env = _Env(tmp_path)
    hdr = csrf_headers(env.parent)

    # Tạo thêm Trẻ B (chính sách mới v1), nâng Trẻ A lên v3 với tên miền chặn riêng
    child_b = env.server.post(
        "/children",
        json={"display_name": "Bé B", "age_group": "12-15"},
        headers=hdr,
    ).json()
    child_b_id = child_b["child_id"]
    env.server.put(
        f"/policies/{env.child_id}",
        json={"custom_blocked_domains": ["child-a-only.test"]},
        headers=hdr,
    )
    env.server.put(
        f"/policies/{env.child_id}",
        json={"daily_quota_weekday_min": 45, "custom_blocked_domains": ["child-a-only.test"]},
        headers=hdr,
    )
    env.server.put(
        f"/policies/{child_b_id}",
        json={"daily_quota_weekday_min": 150, "custom_blocked_domains": ["child-b-only.test"]},
        headers=hdr,
    )
    # Bảo đảm version của Trẻ A (v3) cao hơn Trẻ B (v2) để kiểm tra không bị kẹt anti-rollback/cache cũ!
    assert env.server.get(f"/policies/{env.child_id}").json()["policy_version"] == 3
    assert env.server.get(f"/policies/{child_b_id}").json()["policy_version"] == 2

    # 1. Ghép đôi Agent với Trẻ A và đồng bộ policy v3 + ghi sự kiện/thời gian dùng của Trẻ A
    res_a = env.enroll()
    env.agent.heartbeat(600, False)
    assert env.store.get_policy_version() == 3
    assert env.enforcer.is_domain_blocked("child-a-only.test") is True
    assert env.enforcer.is_domain_blocked("child-b-only.test") is False
    env.store.set_state("used_seconds_today", "600")
    env.store.enqueue_event({
        "idempotency_key": "child-a-stale-ev",
        "device_id": res_a["device_id"],
        "child_id": env.child_id,
        "type": "blocked_domain",
        "subject": "child-a-only.test",
        "duration_sec": 0,
        "policy_id": res_a["policy_id"],
    })

    # 2. Ghép đôi lại chính Agent đó sang Trẻ B
    code_b = create_enroll_code(env.server, env.parent, child_b_id)
    res_b = env.agent.enroll(code_b, "fp-win11-lab-vm-01")
    assert res_b["child_id"] == child_b_id
    assert env.store.get_state("child_id") == child_b_id
    assert env.store.get_state("child_name") == "Bé B"
    assert env.store.get_pending_events() == []
    assert env.store.get_state("used_seconds_today") in (None, "0")

    # Policy của Trẻ B (v2 < v3 của Trẻ A) được nạp ngay lập tức, không còn dính cache Trẻ A!
    assert env.enforcer.current_policy is not None
    assert env.enforcer.current_policy["child_id"] == child_b_id
    assert env.store.get_policy_version() == 2
    assert env.enforcer.current_policy["daily_quota_weekday_min"] == 150
    assert env.enforcer.is_domain_blocked("child-b-only.test") is True
    assert env.enforcer.is_domain_blocked("child-a-only.test") is False
    env.close()


def test_e2e_11_enroll_provisions_hmac_secret_without_env_var(tmp_path: Path) -> None:
    """User Bug #3: Agent không cần cấu hình tay OGK_HMAC_SECRET — nhận trực tiếp khi ghép đôi qua TLS."""
    server = make_server(tmp_path)
    parent = login(server, *PARENT)
    cid = first_child_id(server)
    agent_http = TestClient(server.app, base_url="https://testserver")
    store = LocalStore(tmp_path / "no_env_agent.db")
    # Khởi tạo PolicyEnforcer với khóa rỗng (quên đặt OGK_HMAC_SECRET trên máy Agent)
    enforcer = PolicyEnforcer(store, "")
    agent = SyncClient("https://testserver", store, enforcer, http_client=agent_http)

    code = create_enroll_code(server, parent, cid)
    res = agent.enroll(code, "fp-zero-config-hmac")
    assert res.get("hmac_secret") == TEST_HMAC_SECRET
    assert store.get_state("hmac_secret") == TEST_HMAC_SECRET

    # Chính sách ký HMAC từ Server được xác minh & áp dụng thành công ngay lập tức!
    assert enforcer.current_policy is not None
    assert enforcer.current_policy["child_id"] == cid
    assert store.get_policy_version() == 1
    hb = agent.heartbeat(30, False)
    assert hb["latest_policy_version"] == 1
    store.close()
