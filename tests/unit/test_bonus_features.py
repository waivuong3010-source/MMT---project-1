"""Tests cho 6 tính năng mở rộng (F1 thưởng giờ, F2 path rule, F3 20-20-20, F4 tạm nghỉ 2h, F5 TOTP & audit hash chain)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import time
from pathlib import Path
import sys

from app import database
from app.models import AuditLog, User
from app.security import totp_code
from app.services import verify_audit_chain
from tests.server_testkit import PARENT, csrf_headers, login, make_server

AGENT_DIR = Path(__file__).resolve().parents[2] / "agent"
if str(AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(AGENT_DIR))

from src.local_store import LocalStore  # noqa: E402
from src.policy_enforcer import PolicyEnforcer, compute_policy_hmac  # noqa: E402
from src.screen_time import ScreenTimeTracker  # noqa: E402


def _enroll_agent(client):
    info = login(client, *PARENT)
    cid = client.get("/children").json()["children"][0]["child_id"]
    code = client.post("/enroll/code", json={"child_id": cid}, headers=csrf_headers(info)).json()["code"]
    enr = client.post("/enroll", json={"code": code, "device_fingerprint": "bonus-fp-0001"}).json()
    return {"Authorization": f"Bearer {enr['access_token']}"}, cid, info


def test_f1_reward_task_lifecycle_grants_exact_bonus_minutes(tmp_path: Path) -> None:
    client = make_server(tmp_path)
    dev_auth, cid, info = _enroll_agent(client)
    hdr = csrf_headers(info)

    base_quota = client.get("/children").json()["children"][0]["quota_minutes"]
    # Phụ huynh giao nhiệm vụ thưởng 10 phút (không bị làm tròn thành 15p)
    r_new = client.post(
        "/rewards",
        json={"child_id": cid, "title": "Làm 5 bài Toán", "reward_minutes": 10},
        headers=hdr,
    )
    assert r_new.status_code == 201
    task_id = r_new.json()["id"]

    # Thiết bị (trẻ) xem và báo hoàn thành
    tasks = client.get("/device/rewards", headers=dev_auth).json()["tasks"]
    assert any(t["id"] == task_id and t["title"] == "Làm 5 bài Toán" for t in tasks)
    r_sub = client.post(f"/device/rewards/{task_id}/submit", json={"note": "Con làm xong rồi"}, headers=dev_auth)
    assert r_sub.status_code == 200 and r_sub.json()["status"] == "submitted"

    # Phụ huynh duyệt -> quota tăng đúng +10 phút, signed policy có daily_reward_bonus
    r_dec = client.post(f"/rewards/{task_id}/decide", json={"decision": "approved", "note": "Giỏi lắm!"}, headers=hdr)
    assert r_dec.status_code == 200
    assert r_dec.json()["effects"]["granted_minutes"] == 10

    child_after = next(c for c in client.get("/children").json()["children"] if c["child_id"] == cid)
    assert child_after["reward_bonus_minutes"] == 10
    assert child_after["quota_minutes"] == base_quota + 10

    pol = client.get("/policy", headers=dev_auth).json()
    assert pol["daily_reward_bonus"]["minutes"] == 10

    # Render các trang liên quan không lỗi
    assert client.get(f"/dashboard/rewards?child_id={cid}").status_code == 200
    assert client.get(f"/child-view?child_id={cid}").status_code == 200


def test_f3_eye_break_20_20_20_and_f4_parent_pause_and_reward_agent_side(tmp_path: Path) -> None:
    store = LocalStore(tmp_path / "agent.db")
    secret = "agent-bonus-secret"
    enforcer = PolicyEnforcer(store, secret)
    today_local = datetime.now().astimezone().strftime("%Y-%m-%d")
    base_pol = {
        "policy_id": "pol_b1",
        "policy_version": 1,
        "child_id": "child_01",
        "daily_quota_weekday_min": 60,
        "daily_quota_weekend_min": 60,
        "schedule_matrix_7x48": [[1] * 48 for _ in range(7)],
        "eye_break_enabled": True,
        "daily_reward_bonus": {"day": today_local, "minutes": 10},
        "parent_pause_until": None,
    }
    base_pol["signature_hmac"] = compute_policy_hmac(base_pol, secret)
    assert enforcer.apply_policy(base_pol)

    now_mono = [100.0]
    now_wall = [datetime.now(timezone.utc).timestamp()]
    tracker = ScreenTimeTracker(
        store,
        enforcer,
        clock_fn=lambda: now_mono[0],
        wall_clock_fn=lambda: now_wall[0],
        idle_fn=lambda: 0.0,
        eye_break_interval_sec=1200.0,  # 20 phút
    )

    st0, _ = tracker.tick()
    assert st0.quota_seconds == (60 + 10) * 60
    assert st0.reward_bonus_minutes == 10

    # Dùng liên tục 19 phút -> chưa nhắc nghỉ mắt
    now_mono[0] += 19 * 60
    tracker.tick()
    assert tracker.pop_eye_break_reminder() is False

    # Thêm 1 phút (đủ 20 phút liên tục) -> phát đúng 1 lần nhắc nghỉ mắt 20-20-20
    now_mono[0] += 60
    tracker.tick()
    assert tracker.pop_eye_break_reminder() is True
    assert tracker.pop_eye_break_reminder() is False

    # Bật chế độ tạm nghỉ 2 giờ -> không cộng giờ sử dụng, không khóa dù ngoài lịch
    pause_until = (datetime.fromtimestamp(now_wall[0], tz=timezone.utc) + timedelta(hours=2)).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    paused_pol = {
        **base_pol,
        "policy_version": 2,
        "schedule_matrix_7x48": [[0] * 48 for _ in range(7)],
        "parent_pause_until": pause_until,
    }
    paused_pol["signature_hmac"] = compute_policy_hmac(paused_pol, secret)
    assert enforcer.apply_policy(paused_pol)

    used_before = tracker.tick()[0].used_seconds
    now_mono[0] += 300
    st_paused, _ = tracker.tick()
    assert st_paused.parent_paused is True
    assert st_paused.should_lock is False
    assert st_paused.used_seconds == used_before
    store.close()


def test_f4_server_pause_and_resume_endpoint_and_audit(tmp_path: Path) -> None:
    client = make_server(tmp_path)
    dev_auth, cid, info = _enroll_agent(client)
    hdr = csrf_headers(info)

    r_pause = client.post(f"/policies/{cid}/pause", json={"minutes": 120}, headers=hdr)
    assert r_pause.status_code == 200
    assert r_pause.json()["parent_pause_until"] is not None

    child_paused = next(c for c in client.get("/children").json()["children"] if c["child_id"] == cid)
    assert child_paused["parent_paused"] is True

    # Trẻ thấy rõ sự kiện parent_pause_started (NT5)
    logs_child_res = client.get("/audit?child_id=" + cid).json()["audit_logs"]
    assert any(lg["action_code"] == "parent_pause_started" for lg in logs_child_res)

    r_resume = client.post(f"/policies/{cid}/resume", headers=hdr)
    assert r_resume.status_code == 200
    assert r_resume.json()["parent_pause_until"] is None
    assert client.get("/policy", headers=dev_auth).json()["parent_pause_until"] is None


def test_f5_totp_setup_enable_login_and_disable(tmp_path: Path) -> None:
    client = make_server(tmp_path)
    info = login(client, *PARENT)
    hdr = csrf_headers(info)

    assert client.get("/dashboard/security").status_code == 200
    assert client.get("/auth/totp/status").json()["enabled"] is False

    setup = client.post("/auth/totp/setup", headers=hdr)
    assert setup.status_code == 200
    secret = setup.json()["secret"]
    assert setup.json()["otpauth_uri"].startswith("otpauth://totp/")

    # Bật 2FA với mã sai bị từ chối
    assert client.post("/auth/totp/enable", json={"totp_code": "000000"}, headers=hdr).status_code == 400

    # Bật 2FA với mã đúng (dùng chu kỳ T-1 để kiểm tra luôn luồng đăng nhập T và tắt T+1 trong cùng giây)
    now_ts = time.time()
    enable_code = totp_code(secret, for_time=now_ts - 30)
    assert client.post("/auth/totp/enable", json={"totp_code": enable_code}, headers=hdr).status_code == 200
    assert client.get("/auth/totp/status").json()["enabled"] is True

    # Đăng xuất và thử đăng nhập không có TOTP -> bị từ chối 401
    client.post("/auth/logout", headers=hdr)
    pre_csrf = client.get("/auth/csrf").json()["csrf_token"]
    r_no_totp = client.post(
        "/auth/login",
        json={"username": PARENT[0], "password": PARENT[1], "csrf_token": pre_csrf},
    )
    assert r_no_totp.status_code == 401

    # Phát lại chính mã vừa dùng để bật 2FA -> bị từ chối 401 (RFC 6238 §5.2)
    r_enable_replay = client.post(
        "/auth/login",
        json={
            "username": PARENT[0],
            "password": PARENT[1],
            "totp_code": enable_code,
            "csrf_token": pre_csrf,
        },
    )
    assert r_enable_replay.status_code == 401

    # Đăng nhập với đúng mã TOTP chu kỳ hiện tại (T) -> thành công
    r_ok = client.post(
        "/auth/login",
        json={
            "username": PARENT[0],
            "password": PARENT[1],
            "totp_code": totp_code(secret, for_time=now_ts),
            "csrf_token": pre_csrf,
        },
    )
    assert r_ok.status_code == 200
    new_hdr = csrf_headers(r_ok.json())

    # Tắt 2FA yêu cầu đúng mật khẩu + mã TOTP chu kỳ kế tiếp (T+1)
    next_code = totp_code(secret, for_time=now_ts + 30)
    assert (
        client.post("/auth/totp/disable", json={"password": PARENT[1], "totp_code": next_code}, headers=new_hdr)
        .status_code
        == 200
    )
    assert client.get("/auth/totp/status").json()["enabled"] is False


def test_f5_audit_log_hash_chain_detects_tampering(tmp_path: Path) -> None:
    client = make_server(tmp_path)
    _, cid, info = _enroll_agent(client)
    hdr = csrf_headers(info)
    client.put(f"/policies/{cid}", json={"daily_quota_weekday_min": 55}, headers=hdr)
    client.put(f"/policies/{cid}", json={"daily_quota_weekday_min": 65}, headers=hdr)

    ver_ok = client.get("/audit/verify").json()
    assert ver_ok["valid"] is True and ver_ok["checked"] >= 3
    assert "Hash Chain hợp lệ" in client.get(f"/dashboard/reports?child_id={cid}").text

    # Giả lập kẻ xấu sửa thẳng 1 dòng trong CSDL SQLite -> hash chain phát hiện ngay!
    db = database.SessionLocal()
    row = db.query(AuditLog).order_by(AuditLog.id.asc()).first()
    assert row is not None
    row.action = "tampered_action"
    db.commit()
    result = verify_audit_chain(db)
    db.close()

    assert result["valid"] is False
    assert result["broken_at_id"] == row.id
    assert client.get("/audit/verify").json()["valid"] is False
    assert "Hash Chain lỗi!" in client.get(f"/dashboard/reports?child_id={cid}").text
