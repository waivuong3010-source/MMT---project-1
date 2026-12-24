"""Regression unit tests cho toàn bộ các bản sửa lỗi ở tầng OGK-Agent.

Chạy độc lập được trong cả `agent/.venv` (Python 3.11) lẫn `server/.venv` (Python 3.14).
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import http.server
import ipaddress
import json
from pathlib import Path
import socket
import ssl
import sys
import threading

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from dnslib import QTYPE, RCODE, DNSRecord
import pytest

AGENT_DIR = Path(__file__).resolve().parents[2] / "agent"
if str(AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(AGENT_DIR))

from src.child_app import ChildAppViewModel  # noqa: E402
from src.dns_proxy import DNSProxyEngine  # noqa: E402
from src.http_proxy import HttpPathProxyEngine, LocalHttpProxyServer  # noqa: E402
from src.local_store import LocalStore  # noqa: E402
from src.network_guard import AdapterDnsGuard  # noqa: E402
from src.policy_enforcer import PolicyEnforcer, compute_policy_hmac  # noqa: E402
from src.screen_time import ScreenTimeTracker  # noqa: E402
from src.service import AgentCoordinator  # noqa: E402
from src.sync_client import SyncClient  # noqa: E402
from src.tray_ui import AgentStatus, LocalHttpIPCClient  # noqa: E402


def test_policy_enforcer_rejects_empty_hmac_and_tampered_cache_on_init(tmp_path: Path) -> None:
    store = LocalStore(tmp_path / "enforcer.db")
    secret = "strong-test-hmac-secret-1234567890"
    # PolicyEnforcer không chấp nhận khóa HMAC rỗng
    empty_enforcer = PolicyEnforcer(store, "")
    pol = {"policy_id": "pol_1", "policy_version": 1, "child_id": "child_01"}
    pol["signature_hmac"] = compute_policy_hmac(pol, "")
    assert empty_enforcer.apply_policy(pol) is False

    # Ghi trực tiếp policy bị sửa trái phép vào SQLite -> khởi động lại phải từ chối cache
    valid_pol = {"policy_id": "pol_1", "policy_version": 1, "child_id": "child_01", "daily_quota_weekday_min": 60}
    valid_pol["signature_hmac"] = compute_policy_hmac(valid_pol, secret)
    store.set_state("child_id", "child_01")
    enforcer = PolicyEnforcer(store, secret)
    assert enforcer.apply_policy(valid_pol) is True

    tampered = dict(valid_pol)
    tampered["daily_quota_weekday_min"] = 999
    store.save_policy(tampered)

    reloaded = PolicyEnforcer(store, secret)
    assert reloaded.current_policy is None
    assert store.get_policy() is None
    store.close()


def test_policy_enforcer_sha256_block_beats_name_only_allow_and_normalizes_url_paths(tmp_path: Path) -> None:
    store = LocalStore(tmp_path / "app_path.db")
    secret = "secret-app-path-0001"
    bad_sha = "a" * 64
    good_sha = "b" * 64
    pol = {
        "policy_id": "pol_ap",
        "policy_version": 1,
        "child_id": "child_01",
        "blocked_apps": [{"name": "game.exe", "sha256": bad_sha}],
        "allowed_apps": [
            {"name": "notepad.exe", "sha256": ""},
            {"name": "trusted.exe", "sha256": good_sha},
        ],
        "blocked_url_paths": ["youtube.com/shorts"],
    }
    pol["signature_hmac"] = compute_policy_hmac(pol, secret)
    enforcer = PolicyEnforcer(store, secret)
    assert enforcer.apply_policy(pol) is True

    # Đổi tên game.exe (có SHA-256 bị chặn) thành notepad.exe (chỉ allow theo tên) -> VẪN PHẢI BỊ CHẶN!
    blocked, reason = enforcer.is_app_blocked("notepad.exe", bad_sha)
    assert blocked is True
    assert "SHA-256" in reason

    # File notepad.exe thật (SHA-256 khác) vẫn được phép
    assert enforcer.is_app_blocked("notepad.exe", "c" * 64)[0] is False

    # URL path canonicalization chống bypass %73horts và /a/../shorts
    assert enforcer.is_url_path_blocked("www.youtube.com", "/%73horts/abc") is True
    assert enforcer.is_url_path_blocked("youtube.com", "/watch/../shorts/123") is True
    assert enforcer.is_url_path_blocked("youtube.com", "/watch?v=123") is False
    store.close()


def test_screen_time_persists_date_resists_rollback_and_bonus_after_overshoot(tmp_path: Path) -> None:
    store = LocalStore(tmp_path / "time.db")
    secret = "secret-time-0001"
    pol = {
        "policy_id": "pol_t1",
        "policy_version": 1,
        "child_id": "child_01",
        "daily_quota_weekday_min": 10,
        "daily_quota_weekend_min": 10,
        "schedule_matrix_7x48": [[1] * 48 for _ in range(7)],
    }
    pol["signature_hmac"] = compute_policy_hmac(pol, secret)
    enforcer = PolicyEnforcer(store, secret)
    assert enforcer.apply_policy(pol) is True

    mono = [1000.0]
    day1_wall = [datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc).timestamp()]
    tracker = ScreenTimeTracker(
        store, enforcer, clock_fn=lambda: mono[0], wall_clock_fn=lambda: day1_wall[0], idle_fn=lambda: 0.0
    )
    # usage_date được ghi ngay khi khởi tạo
    assert store.get_state("usage_date") is not None

    tracker.tick(is_session_locked=False, external_idle_seconds=0.0)
    mono[0] += 700.0  # Dùng quá hạn mức 600s (10 phút) thêm 100s
    day1_wall[0] += 700.0
    st_over, _ = tracker.tick(is_session_locked=False, external_idle_seconds=0.0)
    assert st_over.used_seconds == 700

    # Phụ huynh bấm +15 phút sau khi đã quá giờ -> phải có đủ 15 phút (900s) còn lại!
    tracker.add_bonus_minutes(15)
    st_bonus, _ = tracker.tick(is_session_locked=False, external_idle_seconds=0.0)
    assert st_bonus.remaining_seconds == 900

    # Lùi đồng hồ về hôm qua (-86400s) khi offline -> KHÔNG được xóa bộ đếm về 0!
    day1_wall[0] -= 86400.0
    mono[0] += 30.0
    st_rollback, _ = tracker.tick(is_session_locked=False, external_idle_seconds=0.0)
    assert st_rollback.used_seconds >= 730

    # Sang ngày mới thực sự (+2 ngày) -> bộ đếm mới được reset về 0
    day1_wall[0] += 2 * 86400.0
    mono[0] += 10.0
    st_next_day, _ = tracker.tick(is_session_locked=False, external_idle_seconds=0.0)
    assert st_next_day.used_seconds <= 10
    store.close()


def test_dns_proxy_blocks_ddr_canary_and_handles_safesearch_https_qtype(tmp_path: Path) -> None:
    store = LocalStore(tmp_path / "dns.db")
    secret = "secret-dns-0001"
    pol = {
        "policy_id": "pol_dns",
        "policy_version": 1,
        "child_id": "child_01",
        "safesearch_enforced": True,
        "parent_pause_until": None,
    }
    pol["signature_hmac"] = compute_policy_hmac(pol, secret)
    enforcer = PolicyEnforcer(store, secret)
    assert enforcer.apply_policy(pol) is True

    engine = DNSProxyEngine(
        store, enforcer, upstream_fn=lambda q: DNSRecord.parse(q).reply().pack()
    )

    # RFC 9462 DDR canary _dns.resolver.arpa bị chặn NXDOMAIN
    ddr_resp = DNSRecord.parse(engine.handle_query(DNSRecord.question("_dns.resolver.arpa", "SVCB").pack()))
    assert ddr_resp.header.rcode == RCODE.NXDOMAIN

    # SafeSearch QTYPE=HTTPS (65) trả NOERROR rỗng (NODATA) để trình duyệt fallback A/CNAME forcesafesearch
    https_q = DNSRecord.question("www.google.com", "HTTPS").pack()
    https_resp = DNSRecord.parse(engine.handle_query(https_q))
    assert https_resp.header.rcode == RCODE.NOERROR
    assert len(https_resp.rr) == 0

    # Khi đang Parent Pause -> không ghi nhật ký domain_query
    pause_until = (datetime.now(timezone.utc) + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    paused_pol = {**pol, "policy_version": 2, "parent_pause_until": pause_until}
    paused_pol["signature_hmac"] = compute_policy_hmac(paused_pol, secret)
    assert enforcer.apply_policy(paused_pol) is True
    engine.handle_query(DNSRecord.question("example.org", "A").pack())
    assert [e for e in store.get_pending_events() if e["type"] == "domain_query"] == []
    store.close()


def test_http_proxy_blocks_host_header_bypass_and_ipc_ssrf(tmp_path: Path) -> None:
    store = LocalStore(tmp_path / "http.db")
    secret = "secret-http-0001"
    pol = {
        "policy_id": "pol_http",
        "policy_version": 1,
        "child_id": "child_01",
        "blocked_url_paths": ["youtube.com/shorts"],
    }
    pol["signature_hmac"] = compute_policy_hmac(pol, secret)
    enforcer = PolicyEnforcer(store, secret)
    assert enforcer.apply_policy(pol) is True

    engine = HttpPathProxyEngine(store, enforcer)
    proxy = LocalHttpProxyServer(
        engine, enforcer, host="127.0.0.1", port=0, blocked_local_ports={52111}
    )
    proxy.start()
    port = proxy.bound_port
    try:
        # 1. Thử SSRF vào cổng IPC nội bộ 127.0.0.1:52111 qua CONNECT -> phải nhận 403
        with socket.create_connection(("127.0.0.1", port), timeout=3.0) as s:
            s.sendall(b"CONNECT 127.0.0.1:52111 HTTP/1.1\r\nHost: 127.0.0.1:52111\r\n\r\n")
            resp1 = s.recv(4096)
        assert b"403 Forbidden" in resp1

        # 2. Thử bypass Host header trên plain HTTP (URI ghi host khác nhưng Host: youtube.com/shorts) -> 403
        with socket.create_connection(("127.0.0.1", port), timeout=3.0) as s:
            s.sendall(
                b"GET http://example.org/shorts/123 HTTP/1.1\r\n"
                b"Host: youtube.com\r\n"
                b"Connection: close\r\n\r\n"
            )
            resp2 = s.recv(4096)
        assert b"403 Forbidden" in resp2
    finally:
        proxy.stop()
        store.close()


def test_pre_request_tls_pin_rejects_before_sending_http_bytes(tmp_path: Path) -> None:
    """TLS pinning phải từ chối NGAY trong bước bắt tay TLS trước khi gửi bất kỳ byte HTTP/Bearer token nào."""
    now = datetime.now(timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "OGK-PrePin-CA")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_cert_sign=True,
                crl_sign=True,
                key_encipherment=False,
                content_commitment=False,
                data_encipherment=False,
                key_agreement=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )
    srv_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    srv_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    srv_cert = (
        x509.CertificateBuilder()
        .subject_name(srv_name)
        .issuer_name(ca_name)
        .public_key(srv_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.IPv4Address("127.0.0.1"))]), critical=False)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )

    ca_path = tmp_path / "ca.crt"
    srv_crt = tmp_path / "server.crt"
    srv_key_path = tmp_path / "server.key"
    ca_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    srv_crt.write_bytes(srv_cert.public_bytes(serialization.Encoding.PEM))
    srv_key_path.write_bytes(
        srv_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )

    received_requests: list[str] = []

    class _RecordingHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            received_requests.append(self.headers.get("Authorization", ""))
            body = b'{"requests":[]}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RecordingHandler)
    port = httpd.server_address[1]
    srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_ctx.load_cert_chain(certfile=str(srv_crt), keyfile=str(srv_key_path))
    httpd.socket = srv_ctx.wrap_socket(httpd.socket, server_side=True)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()

    store = LocalStore(tmp_path / "prepin.db")
    store.set_state("access_token", "secret-bearer-token-must-not-leak")
    enforcer = PolicyEnforcer(store, "pin-secret")
    bad_client = SyncClient(
        f"https://127.0.0.1:{port}",
        store,
        enforcer,
        ca_cert_path=ca_path,
        pinned_server_sha256="f" * 64,
    )
    try:
        with pytest.raises(ssl.SSLCertVerificationError):
            bad_client.list_device_requests()
        # Server KHÔNG HỀ nhận được bất kỳ request HTTP hay Bearer token nào!
        assert received_requests == []
    finally:
        bad_client.close()
        httpd.shutdown()
        httpd.server_close()
        store.close()


def test_network_guard_refuses_loopback_backup_and_keeps_backup_on_restore_failure(tmp_path: Path) -> None:
    store = LocalStore(tmp_path / "guard.db")
    # Giả lập adapter đang có DNS 127.0.0.1 do crash từ phiên trước -> không được lưu 127.0.0.1 làm DNS gốc!
    def fake_runner_loopback(cmd: list[str]) -> tuple[int, str, str]:
        if cmd[:3] == ["netsh", "interface", "show"]:
            return (0, "Admin State    State          Type             Interface Name\n-------------------------------------------------------------------------\nEnabled        Connected      Dedicated        Wi-Fi\n", "")
        if cmd[:4] == ["netsh", "interface", "ipv4", "show"]:
            return (0, 'Configuration for interface "Wi-Fi"\n    Statically Configured DNS Servers:    127.0.0.1\n', "")
        if cmd[:4] == ["netsh", "interface", "ipv6", "show"]:
            return (0, 'Configuration for interface "Wi-Fi"\n    Statically Configured DNS Servers:    ::1\n', "")
        return (0, "", "")

    guard = AdapterDnsGuard(store, cmd_runner=fake_runner_loopback)
    guard.activate()
    backup = json.loads(store.get_state("dns_backup_v1") or "{}")
    assert backup["Wi-Fi"]["v4"]["mode"] == "dhcp"
    assert backup["Wi-Fi"]["v6"]["mode"] == "dhcp"

    # Nếu lệnh netsh restore thất bại -> phải giữ lại dns_backup_v1 để lần sau thử khôi phục tiếp
    def fake_runner_fail_restore(cmd: list[str]) -> tuple[int, str, str]:
        return (1, "", "Access denied")

    guard_fail = AdapterDnsGuard(store, cmd_runner=fake_runner_fail_restore)
    guard_fail.restore()
    assert store.get_state("dns_backup_v1") is not None
    store.close()


def test_wipe_child_data_preserves_enrollment_and_clears_activity(tmp_path: Path) -> None:
    store = LocalStore(tmp_path / "wipe_child.db")
    store.set_state("device_id", "dev_01")
    store.set_state("child_id", "child_01")
    store.set_state("access_token", "tok_a")
    store.set_state("refresh_token", "tok_r")
    store.set_state("hmac_secret", "hmac_s")
    store.set_state("pinned_server_sha256", "a" * 64)
    store.set_state("dns_backup_v1", '{"Wi-Fi":{"v4":{"mode":"dhcp","servers":[]}}}')
    store.set_state("used_seconds_today", "1234")
    store.set_state("force_locked", "1")
    store.save_policy({"policy_id": "p1", "policy_version": 2, "child_id": "child_01"})
    store.enqueue_event({
        "idempotency_key": "k1",
        "device_id": "dev_01",
        "child_id": "child_01",
        "type": "app_stop",
        "subject": "app.exe",
        "duration_sec": 60,
        "policy_id": "p1",
    })
    store.add_audit_log("test", "detail")

    store.wipe_child_data()

    # Giữ nguyên ghép đôi & bản sao lưu DNS
    assert store.get_state("device_id") == "dev_01"
    assert store.get_state("child_id") == "child_01"
    assert store.get_state("access_token") == "tok_a"
    assert store.get_state("refresh_token") == "tok_r"
    assert store.get_state("hmac_secret") == "hmac_s"
    assert store.get_state("pinned_server_sha256") == "a" * 64
    assert store.get_state("dns_backup_v1") == '{"Wi-Fi":{"v4":{"mode":"dhcp","servers":[]}}}'

    # Xóa sạch hoạt động & cache chính sách
    assert store.get_state("used_seconds_today") is None
    assert store.get_state("force_locked") is None
    assert store.get_policy() is None
    assert store.get_pending_events() == []
    assert store.get_recent_audit_logs() == []
    store.close()


def test_ipc_enroll_zero_terminal_reenroll_antihijack_and_peek(tmp_path: Path) -> None:
    """Kiểm thử /ipc/enroll: ghép đôi không cần terminal, peek không nuốt cảnh báo, đổi trẻ và chống đổi server trái phép."""
    secret1 = "hmac-secret-srv1-child1-0123456789"
    secret2 = "hmac-secret-srv1-child2-abcdef0123"
    secret_srv2 = "hmac-secret-srv2-child99-9876543210"

    pol_c1 = {
        "policy_id": "pol_c1",
        "policy_version": 3,
        "child_id": "child_01",
        "child_name": "Bé Minh",
        "daily_quota_weekday_min": 90,
        "daily_quota_weekend_min": 120,
    }
    pol_c1["signature_hmac"] = compute_policy_hmac(pol_c1, secret1)

    pol_c2 = {
        "policy_id": "pol_c2",
        "policy_version": 1,
        "child_id": "child_02",
        "child_name": "Bé Lan",
        "daily_quota_weekday_min": 60,
        "daily_quota_weekend_min": 90,
    }
    pol_c2["signature_hmac"] = compute_policy_hmac(pol_c2, secret2)

    pol_c99 = {
        "policy_id": "pol_c99",
        "policy_version": 2,
        "child_id": "child_99",
        "child_name": "Bé Hải",
        "daily_quota_weekday_min": 75,
        "daily_quota_weekend_min": 100,
    }
    pol_c99["signature_hmac"] = compute_policy_hmac(pol_c99, secret_srv2)

    active_srv1_policy = {"current": pol_c1}

    class _MockOgkSrv1(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def _reply(self, code: int, obj: dict) -> None:
            raw = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:  # noqa: N802
            if self.path.startswith("/policy"):
                self._reply(200, active_srv1_policy["current"])
                return
            self._reply(404, {"detail": "not_found"})

        def do_POST(self) -> None:  # noqa: N802
            ln = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(ln).decode("utf-8") or "{}")
            if self.path == "/enroll":
                code = body.get("code")
                if code == "AB12CD34":
                    active_srv1_policy["current"] = pol_c1
                    self._reply(
                        200,
                        {
                            "device_id": "dev_c1",
                            "child_id": "child_01",
                            "child_name": "Bé Minh",
                            "policy_id": "pol_c1",
                            "latest_policy_version": 3,
                            "access_token": "tok_c1_access",
                            "refresh_token": "tok_c1_refresh",
                            "hmac_secret": secret1,
                        },
                    )
                    return
                if code == "EF56GH78":
                    active_srv1_policy["current"] = pol_c2
                    self._reply(
                        200,
                        {
                            "device_id": "dev_c2",
                            "child_id": "child_02",
                            "child_name": "Bé Lan",
                            "policy_id": "pol_c2",
                            "latest_policy_version": 1,
                            "access_token": "tok_c2_access",
                            "refresh_token": "tok_c2_refresh",
                            "hmac_secret": secret2,
                        },
                    )
                    return
                self._reply(400, {"detail": "Invalid enrollment code"})
                return
            if self.path == "/device/uninstall":
                if body.get("parent_password") == "OgkParent@2026" and body.get("totp_code") == "654321":
                    self._reply(200, {"ok": True, "uninstall_token": "u_tok"})
                else:
                    self._reply(403, {"detail": "Sai mật khẩu phụ huynh hoặc thiếu mã 2FA."})
                return
            self._reply(404, {"detail": "not_found"})

    class _MockOgkSrv2(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def _reply(self, code: int, obj: dict) -> None:
            raw = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:  # noqa: N802
            if self.path.startswith("/policy"):
                self._reply(200, pol_c99)
                return
            self._reply(404, {"detail": "not_found"})

        def do_POST(self) -> None:  # noqa: N802
            ln = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(ln).decode("utf-8") or "{}")
            if self.path == "/enroll" and body.get("code") == "ZX90CV12":
                self._reply(
                    200,
                    {
                        "device_id": "dev_c99",
                        "child_id": "child_99",
                        "child_name": "Bé Hải",
                        "policy_id": "pol_c99",
                        "latest_policy_version": 2,
                        "access_token": "tok_c99_access",
                        "refresh_token": "tok_c99_refresh",
                        "hmac_secret": secret_srv2,
                    },
                )
                return
            self._reply(400, {"detail": "Invalid"})

    srv1 = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockOgkSrv1)
    srv2 = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockOgkSrv2)
    threading.Thread(target=srv1.serve_forever, daemon=True).start()
    threading.Thread(target=srv2.serve_forever, daemon=True).start()
    srv1_url = f"http://127.0.0.1:{srv1.server_address[1]}"
    srv2_url = f"http://127.0.0.1:{srv2.server_address[1]}"

    store = LocalStore(tmp_path / "ipc_enroll.db")
    enforcer = PolicyEnforcer(store, "")
    coord = AgentCoordinator(
        store,
        enforcer,
        sync_client=None,
        ipc_port=0,
        enable_dns=False,
        enable_ws=False,
        ipc_token="ipc-test-token-123",
    )
    coord.start()
    assert coord._ipc_server is not None
    ipc_port = coord._ipc_server.server_address[1]
    ipc = LocalHttpIPCClient(f"http://127.0.0.1:{ipc_port}", local_token="ipc-test-token-123")

    try:
        # 1. Từ chối URL HTTP không phải loopback hoặc mã sai định dạng
        bad_url = ipc.enroll_device("AB12CD34", server_url="http://evil.example.com:8443")
        assert bad_url.get("ok") is False
        bad_code = ipc.enroll_device("SHORT", server_url=srv1_url)
        assert bad_code.get("ok") is False

        # 2. Ghép đôi lần đầu không cần terminal -> nhận khóa HMAC tự động & nạp chính sách pol_c1 (v3)
        res1 = ipc.enroll_device("AB12CD34", server_url=srv1_url)
        assert res1.get("ok") is True
        assert store.get_state("child_id") == "child_01"
        assert store.get_state("hmac_secret") == secret1
        assert enforcer.current_policy is not None
        assert enforcer.current_policy["policy_id"] == "pol_c1"

        # 3. GET /ipc/status?peek=1 (cho Child App) không được nuốt mất pending_block_events của Tray UI
        coord.ipc_state.push_block_event("blocked_domain", "tiktok.com", "Mạng xã hội", "pol_c1")
        peek_st = ipc.get_status(peek=True)
        assert len(peek_st.pending_block_events) == 1
        tray_st1 = ipc.get_status(peek=False)
        assert len(tray_st1.pending_block_events) == 1
        tray_st2 = ipc.get_status(peek=False)
        assert len(tray_st2.pending_block_events) == 0

        # 4. Ghép đôi lại sang trẻ khác (policy_version=1 thấp hơn v3 cũ) trên CÙNG server -> xóa sạch cache cũ
        store.set_state("used_seconds_today", "2400")
        res2 = ipc.enroll_device("EF56GH78", server_url=srv1_url)
        assert res2.get("ok") is True
        assert store.get_state("child_id") == "child_02"
        assert store.get_state("hmac_secret") == secret2
        assert enforcer.current_policy is not None
        assert enforcer.current_policy["policy_id"] == "pol_c2"

        # 5. Chống chiếm quyền (STRIDE Spoofing): đổi sang server_url khác mà không có mật khẩu Phụ huynh -> bị chặn 403!
        hijack = ipc.enroll_device("ZX90CV12", server_url=srv2_url)
        assert hijack.get("ok") is False
        assert store.get_state("child_id") == "child_02"
        assert store.get_state("server_url") == srv1_url

        wrong_pw = ipc.enroll_device(
            "ZX90CV12", server_url=srv2_url, parent_password="WrongPassword", totp_code="000000"
        )
        assert wrong_pw.get("ok") is False
        assert store.get_state("child_id") == "child_02"

        # Khi cung cấp đúng mật khẩu Phụ huynh + mã TOTP hợp lệ -> cho phép đổi sang server mới
        legit_switch = ipc.enroll_device(
            "ZX90CV12",
            server_url=srv2_url,
            parent_password="OgkParent@2026",
            totp_code="654321",
        )
        assert legit_switch.get("ok") is True
        assert store.get_state("child_id") == "child_99"
        assert store.get_state("server_url") == srv2_url
        assert enforcer.current_policy is not None
        assert enforcer.current_policy["policy_id"] == "pol_c99"
    finally:
        coord.stop()
        srv1.shutdown()
        srv1.server_close()
        srv2.shutdown()
        srv2.server_close()
        store.close()


def test_child_app_view_model_parent_paused_and_reward_bonus() -> None:
    paused_st = AgentStatus(
        child_name="Bé Minh",
        device_id="dev_01",
        used_minutes=35,
        quota_minutes=110,
        remaining_minutes=75,
        is_locked=False,
        online=True,
        parent_paused=True,
        parent_pause_until="2026-12-24T13:30:00Z",
        reward_bonus_minutes=20,
    )
    vm_paused = ChildAppViewModel.from_status(paused_st)
    assert "Đang tạm nghỉ kiểm soát" in vm_paused.remaining_text
    assert "Ba/Mẹ đang tạm nghỉ kiểm soát" in vm_paused.status_badge_text
    assert "+20p thưởng" in vm_paused.used_text
    assert vm_paused.progress_color == "#2563eb"


def test_ipc_enroll_restarts_ws_thread_on_server_switch_and_null_fg_app(tmp_path: Path) -> None:
    """Khi /ipc/enroll đổi server_url, luồng WS cũ phải dừng và khởi tạo lại tới server mới; foreground_app=None không thành 'none'."""
    secret1 = "hmac-ws-srv1-0123456789abcdef"
    secret2 = "hmac-ws-srv2-fedcba9876543210"
    pol1 = {"policy_id": "p1", "policy_version": 1, "child_id": "c1", "child_name": "Minh"}
    pol1["signature_hmac"] = compute_policy_hmac(pol1, secret1)
    pol2 = {"policy_id": "p2", "policy_version": 1, "child_id": "c2", "child_name": "Lan"}
    pol2["signature_hmac"] = compute_policy_hmac(pol2, secret2)

    def _make_mock_srv(code_ok: str, child_id: str, secret: str, pol: dict) -> http.server.ThreadingHTTPServer:
        class _H(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args) -> None:  # noqa: A002
                return

            def _reply(self, code: int, obj: dict) -> None:
                raw = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:  # noqa: N802
                if self.path.startswith("/policy"):
                    self._reply(200, pol)
                else:
                    self._reply(404, {})

            def do_POST(self) -> None:  # noqa: N802
                ln = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(ln).decode("utf-8") or "{}")
                if self.path == "/enroll" and body.get("code") == code_ok:
                    self._reply(
                        200,
                        {
                            "device_id": f"dev_{child_id}",
                            "child_id": child_id,
                            "child_name": pol["child_name"],
                            "policy_id": pol["policy_id"],
                            "latest_policy_version": 1,
                            "access_token": f"tok_{child_id}",
                            "refresh_token": f"ref_{child_id}",
                            "hmac_secret": secret,
                        },
                    )
                elif self.path == "/device/uninstall" and body.get("parent_password") == "OgkParent@2026":
                    self._reply(200, {"ok": True, "authorized": True})
                else:
                    self._reply(403, {"detail": "denied"})

        s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _H)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        return s

    srv1 = _make_mock_srv("AA11BB22", "c1", secret1, pol1)
    srv2 = _make_mock_srv("CC33DD44", "c2", secret2, pol2)
    url1 = f"http://127.0.0.1:{srv1.server_address[1]}"
    url2 = f"http://127.0.0.1:{srv2.server_address[1]}"

    ws_targets: list[tuple[str, threading.Event]] = []
    store = LocalStore(tmp_path / "ws_switch.db")
    enforcer = PolicyEnforcer(store, "")
    coord = AgentCoordinator(
        store,
        enforcer,
        sync_client=None,
        ipc_port=0,
        enable_dns=False,
        enable_ws=True,
        ipc_token="tok-ws-test",
    )

    def _fake_ws_loop(client: SyncClient, ws_stop: threading.Event) -> None:
        ws_targets.append((client._base_url, ws_stop))
        ws_stop.wait(timeout=5.0)

    coord._run_ws_loop = _fake_ws_loop  # type: ignore[method-assign]
    coord.start()
    assert coord._ipc_server is not None
    ipc = LocalHttpIPCClient(
        f"http://127.0.0.1:{coord._ipc_server.server_address[1]}",
        local_token="tok-ws-test",
    )
    try:
        # 1. Heartbeat với foreground_app=None không được biến thành chuỗi "none"
        ipc._request(
            "POST",
            "/ipc/tray-heartbeat",
            {"icon_visible": True, "foreground_app": None, "foreground_exe": None},
        )
        assert coord.ipc_state.get_recent_external_foreground() == (None, None)

        # 2. Ghép đôi srv1 -> luồng WS khởi chạy tới url1
        assert ipc.enroll_device("AA11BB22", server_url=url1).get("ok") is True
        deadline = __import__("time").monotonic() + 2.0
        while len(ws_targets) < 1 and __import__("time").monotonic() < deadline:
            __import__("time").sleep(0.02)
        assert len(ws_targets) == 1
        assert ws_targets[0][0] == url1
        first_ws_stop = ws_targets[0][1]

        # 3. Đổi sang srv2 -> luồng WS cũ phải nhận tín hiệu dừng và luồng WS mới trỏ tới url2
        assert ipc.enroll_device("CC33DD44", server_url=url2, parent_password="OgkParent@2026").get("ok") is True
        deadline = __import__("time").monotonic() + 2.0
        while len(ws_targets) < 2 and __import__("time").monotonic() < deadline:
            __import__("time").sleep(0.02)
        assert first_ws_stop.is_set() is True
        assert len(ws_targets) == 2
        assert ws_targets[1][0] == url2
    finally:
        coord.stop()
        srv1.shutdown()
        srv1.server_close()
        srv2.shutdown()
        srv2.server_close()
        store.close()


def test_http_proxy_blocks_ipv4_mapped_and_unspecified_ssrf_and_screen_time_sleep_cap(tmp_path: Path) -> None:
    """Proxy chặn SSRF qua 0.0.0.0 / ::ffff:127.0.0.1; ScreenTimeTracker không cộng dồn giờ ngủ đông."""
    store = LocalStore(tmp_path / "ssrf_sleep.db")
    enforcer = PolicyEnforcer(store, "sec")
    engine = HttpPathProxyEngine(store, enforcer)
    proxy = LocalHttpProxyServer(engine, enforcer, host="127.0.0.1", port=0, blocked_local_ports={52111})
    try:
        assert proxy._is_forbidden_self_target("0.0.0.0", 52111) is True
        assert proxy._is_forbidden_self_target("::ffff:127.0.0.1", 52111) is True
        assert proxy._is_forbidden_self_target("[::ffff:127.0.0.1]", 52111) is True
        assert proxy._is_forbidden_self_target("::", 52111) is True
        assert proxy._is_forbidden_self_target("8.8.8.8", 52111) is False

        now_mono = [1000.0]
        tracker = ScreenTimeTracker(
            store,
            enforcer,
            clock_fn=lambda: now_mono[0],
            wall_clock_fn=lambda: 1700000000.0,
            idle_fn=lambda: 0.0,
            max_tick_elapsed_sec=300.0,
        )
        tracker.tick()
        # Giả lập máy ngủ đông 1 giờ (3600s > 300s) -> không cộng dồn 3600s
        now_mono[0] += 3600.0
        st1, _ = tracker.tick()
        assert st1.used_seconds == 0.0
        # Nhịp hoạt động bình thường 10s -> cộng đúng 10s
        now_mono[0] += 10.0
        st2, _ = tracker.tick()
        assert st2.used_seconds == 10.0
    finally:
        store.close()
