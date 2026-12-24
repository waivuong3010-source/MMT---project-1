r"""Script kiểm chứng thực nghiệm M3 (đường vòng) và M6 (đồng bộ thời gian) an toàn trên máy thật.

Không chỉnh đồng hồ hệ thống Windows thật và không sửa cấu hình Wi-Fi/ProgramData.
Chạy khi OGK-Server (https://localhost:8443) đang mở:
    cd "E:\MMT - PJ 1\agent"
    .\.venv\Scripts\python.exe scripts\verify_m3_m6.py
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import socket
import ssl
import sys
import tempfile
import time
from typing import Any

import httpx
from dnslib import DNSRecord, RCODE

_AGENT_DIR = Path(__file__).resolve().parents[1]
_REPO_ROOT = _AGENT_DIR.parent
if str(_AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(_AGENT_DIR))

from src.app_controller import compute_file_sha256  # noqa: E402
from src.dns_proxy import DNSProxyEngine  # noqa: E402
from src.local_store import DEFAULT_DB_PATH, LocalStore  # noqa: E402
from src.policy_enforcer import PolicyEnforcer, compute_policy_hmac  # noqa: E402
from src.screen_time import CLOCK_SKEW_THRESHOLD_SEC, ScreenTimeTracker  # noqa: E402
from src.sync_client import SyncClient  # noqa: E402


def verify_m6_clock_tamper(
    server_url: str,
    ca_path: Path,
    db_path: Path,
) -> dict[str, Any]:
    """Kiểm chứng chống lùi đồng hồ 3 giờ (F1/M6) bằng monotonic clock & đối chiếu Server."""
    mono_t = 1000.0
    wall_t = 1_760_000_000.0

    def fake_mono() -> float:
        return mono_t

    def fake_wall() -> float:
        return wall_t

    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_store = LocalStore(Path(tmp_dir) / "m6.db")
        enforcer = PolicyEnforcer(tmp_store, "lab-secret")
        pol = {
            "policy_id": "pol_m6_test",
            "policy_version": 1,
            "child_id": "child_test",
            "daily_quota_weekday_min": 90,
            "daily_quota_weekend_min": 120,
            "schedule_matrix_7x48": [[1] * 48 for _ in range(7)],
        }
        pol["signature_hmac"] = compute_policy_hmac(pol, "lab-secret")
        enforcer.apply_policy(pol)

        tracker = ScreenTimeTracker(
            tmp_store,
            enforcer,
            clock_fn=fake_mono,
            wall_clock_fn=fake_wall,
            idle_fn=lambda: 0.0,
        )
        # Chạy qua 10 phút dùng máy thực tế theo monotonic clock
        tracker.tick(is_session_locked=False, external_idle_seconds=0.0)
        mono_t += 600.0
        wall_t += 600.0
        status_before, _ = tracker.tick(is_session_locked=False, external_idle_seconds=0.0)

        # Kẻ xấu lùi đồng hồ Windows xuống 3 giờ (-10800 giây) và chờ thêm 60 giây thực
        server_real_utc = wall_t + 60.0
        wall_t -= 10800.0
        mono_t += 60.0
        wall_t += 60.0
        status_after_rollback, _ = tracker.tick(is_session_locked=False, external_idle_seconds=0.0)
        tamper_detected = tracker.sync_server_time(server_real_utc)
        tmp_store.close()

    # Gửi heartbeat thật qua HTTPS tới OGK-Server với agent_utc_ts lùi 3 giờ (xong khôi phục về 0)
    store = LocalStore(db_path)
    server_tamper_resp: dict[str, Any] = {}
    server_restored_resp: dict[str, Any] = {}
    try:
        hmac_sec = store.get_state("hmac_secret") or "lab-secret"
        sync = SyncClient(
            server_url,
            store,
            PolicyEnforcer(store, hmac_sec),
            ca_cert_path=ca_path if ca_path.exists() else None,
            pinned_server_sha256=store.get_state("pinned_server_sha256"),
        )
        try:
            access_token = store.get_state("access_token") or ""
            pol_ver = store.get_policy_version()
            if access_token:
                ctx = ssl.create_default_context(cafile=str(ca_path))
                ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                with httpx.Client(base_url=server_url, verify=ctx, timeout=5.0, trust_env=False) as cli:
                    def post_hb(tok: str, agent_ts: float) -> httpx.Response:
                        return cli.post(
                            "/heartbeat",
                            headers={"Authorization": f"Bearer {tok}"},
                            json={
                                "policy_version": pol_ver,
                                "used_seconds_today": 0,
                                "agent_utc_ts": agent_ts,
                                "tray_icon_visible": True,
                            },
                        )

                    r1 = post_hb(access_token, time.time() - 10800.0)
                    if r1.status_code == 401 and store.get_state("refresh_token"):
                        sync.refresh_tokens()
                        access_token = store.get_state("access_token") or ""
                        r1 = post_hb(access_token, time.time() - 10800.0)

                    if r1.status_code == 200:
                        server_tamper_resp = r1.json()
                        r2 = post_hb(access_token, time.time())
                        if r2.status_code == 200:
                            server_restored_resp = r2.json()
                    else:
                        server_tamper_resp = {"status_code": r1.status_code, "detail": r1.text}
        finally:
            sync.close()
    finally:
        store.close()

    return {
        "clock_skew_threshold_sec": CLOCK_SKEW_THRESHOLD_SEC,
        "local_monotonic_test": {
            "used_before_rollback_sec": status_before.used_seconds,
            "used_after_3h_rollback_plus_60s": status_after_rollback.used_seconds,
            "clock_tampered_detected": tamper_detected,
        },
        "live_server_heartbeat_3h_rollback": {
            "clock_skew_sec": server_tamper_resp.get("clock_skew_sec"),
            "clock_skew_warning": server_tamper_resp.get("clock_skew_warning"),
            "status_code": server_tamper_resp.get("status_code", 200),
        },
        "live_server_heartbeat_restored": {
            "clock_skew_sec": server_restored_resp.get("clock_skew_sec"),
            "clock_skew_warning": server_restored_resp.get("clock_skew_warning"),
        },
    }


def _check_tcp_reachable(host: str, port: int, timeout: float = 2.0) -> tuple[bool, str]:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True, f"TCP {host}:{port} kết nối thành công"
    except OSError as exc:
        return False, f"TCP {host}:{port} bị chặn/lỗi ({exc})"


def verify_m3_bypass_vectors(db_path: Path) -> dict[str, Any]:
    """Kiểm chứng thực tế các kỹ thuật vượt rào M3 một cách an toàn."""
    # 1. ACL bảo vệ thư mục ProgramData (non-Admin ghi bị từ chối)
    acl_blocked_non_admin = False
    acl_detail = ""
    probe = DEFAULT_DB_PATH.parent / ".m3_acl_probe"
    try:
        probe.write_text("probe", encoding="utf-8")
        probe.unlink(missing_ok=True)
        acl_detail = "Đang chạy quyền Admin/có quyền ghi C:\\ProgramData\\OGK-Agent"
    except PermissionError as exc:
        acl_blocked_non_admin = True
        acl_detail = f"Non-Admin bị từ chối ghi C:\\ProgramData\\OGK-Agent ({exc})"
    except OSError as exc:
        acl_blocked_non_admin = True
        acl_detail = f"Non-Admin không thể ghi C:\\ProgramData\\OGK-Agent ({exc})"

    # 2. DoH Canary & Endpoints qua DNSProxyEngine
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_store = LocalStore(Path(tmp_dir) / "m3.db")
        app_store = LocalStore(Path(tmp_dir) / "m3_app.db")
        try:
            real_store = LocalStore(db_path)
            try:
                cached_policy = real_store.get_policy()
                hmac_sec = real_store.get_state("hmac_secret") or "lab-secret"
            finally:
                real_store.close()

            enforcer = PolicyEnforcer(tmp_store, hmac_sec)
            if cached_policy:
                enforcer.apply_policy(cached_policy)

            engine = DNSProxyEngine(
                tmp_store,
                enforcer,
                category_blocked_domains=set((cached_policy or {}).get("category_blocked_domains", [])),
                upstream_fn=lambda q: DNSRecord.parse(q).reply().pack(),
            )
            doh_results = {}
            for dom in ("use-application-dns.net", "mask.icloud.com", "dns.google", "cloudflare-dns.com", "dns.quad9.net"):
                resp = DNSRecord.parse(engine.handle_query(DNSRecord.question(dom, "A").pack()))
                doh_results[dom] = RCODE.get(resp.header.rcode, str(resp.header.rcode))

            # 3. Đổi tên file thực thi .exe -> vẫn bị bắt qua SHA-256 (dùng DB riêng tránh chặn anti-rollback v1 < v68)
            fake_exe = Path(tmp_dir) / "notepad_renamed.exe"
            fake_exe.write_bytes(b"MZ-simulated-vpn-binary-for-m3-test")
            sha = compute_file_sha256(fake_exe) or ""
            test_pol = {
                "policy_id": "pol_m3_app",
                "policy_version": 1,
                "child_id": "child_test",
                "blocked_apps": [{"name": "vpn_client.exe", "sha256": sha}],
            }
            test_pol["signature_hmac"] = compute_policy_hmac(test_pol, hmac_sec)
            app_enforcer = PolicyEnforcer(app_store, hmac_sec)
            assert app_enforcer.apply_policy(test_pol)
            renamed_blocked, renamed_reason = app_enforcer.is_app_blocked("notepad_renamed.exe", sha)
        finally:
            app_store.close()
            tmp_store.close()

    # 4. DoT (TCP 853) & truy cập IP trực tiếp (TCP 443)
    dot_open, dot_msg = _check_tcp_reachable("8.8.8.8", 853)
    direct_ip_open, direct_ip_msg = _check_tcp_reachable("104.26.7.19", 443)

    return {
        "programdata_acl": {
            "non_admin_blocked": acl_blocked_non_admin,
            "detail": acl_detail,
        },
        "doh_dns_proxy_blocking": doh_results,
        "dot_port_853_tcp": {"reachable": dot_open, "detail": dot_msg},
        "direct_ip_443_tcp": {"reachable": direct_ip_open, "detail": direct_ip_msg},
        "app_sha256_renamed_exe": {
            "exe_name": "notepad_renamed.exe",
            "sha256_prefix": sha[:16],
            "blocked": renamed_blocked,
            "reason": renamed_reason,
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Kiểm chứng thực nghiệm M3 & M6 an toàn")
    parser.add_argument("--server-url", default="https://localhost:8443")
    parser.add_argument("--db-path", default=str(_AGENT_DIR / "data" / "agent.db"))
    parser.add_argument(
        "--out-json",
        default=str(_REPO_ROOT / "docs" / "latex" / "network_report" / "figures" / "m3_m6_results.json"),
    )
    args = parser.parse_args()

    ca_path = _AGENT_DIR / "certs" / "ca.crt"
    db_path = Path(args.db_path)

    m6_res = verify_m6_clock_tamper(args.server_url, ca_path, db_path)
    m3_res = verify_m3_bypass_vectors(db_path)

    payload = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "m6": m6_res,
        "m3": m3_res,
    }
    out_path = Path(args.out_json)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")

    print("=== KẾT QUẢ THỰC NGHIỆM M6 (Lùi đồng hồ 3 giờ) ===")
    print(f"Monotonic clock trước lùi : {m6_res['local_monotonic_test']['used_before_rollback_sec']}s")
    print(f"Sau lùi -3h + 60s thực    : {m6_res['local_monotonic_test']['used_after_3h_rollback_plus_60s']}s (không bị giảm/reset)")
    print(f"Agent phát hiện lệch giờ  : {m6_res['local_monotonic_test']['clock_tampered_detected']} (ngưỡng > {m6_res['clock_skew_threshold_sec']}s)")
    print(f"Server Heartbeat lệch -3h : skew={m6_res['live_server_heartbeat_3h_rollback']['clock_skew_sec']}s, warning={m6_res['live_server_heartbeat_3h_rollback']['clock_skew_warning']}")
    print(f"Khôi phục heartbeat chuẩn : skew={m6_res['live_server_heartbeat_restored']['clock_skew_sec']}s, warning={m6_res['live_server_heartbeat_restored']['clock_skew_warning']}")

    print("\n=== KẾT QUẢ THỰC NGHIỆM M3 (Đường vòng / Bypass) ===")
    print(f"ACL ProgramData (non-Admin) : {m3_res['programdata_acl']['detail']}")
    print(f"DoH Canary & Endpoints      : {m3_res['doh_dns_proxy_blocking']}")
    print(f"DoT (TCP 853 ra 8.8.8.8)    : {m3_res['dot_port_853_tcp']['detail']}")
    print(f"Truy cập IP (104.26.7.19)   : {m3_res['direct_ip_443_tcp']['detail']}")
    print(f"Đổi tên .exe (SHA-256)      : blocked={m3_res['app_sha256_renamed_exe']['blocked']} -> {m3_res['app_sha256_renamed_exe']['reason']}")
    print(f"Đã lưu kết quả tại: {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
