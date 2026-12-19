"""Unit tests cho HTTP/HTTPS Proxy cục bộ lọc theo đường dẫn (F2 CÓ THÌ TỐT)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import socket
import sys
import threading

AGENT_DIR = Path(__file__).resolve().parents[2] / "agent"
if str(AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(AGENT_DIR))

from src.http_proxy import HttpPathProxyEngine, LocalHttpProxyServer  # noqa: E402
from src.local_store import LocalStore  # noqa: E402
from src.policy_enforcer import PolicyEnforcer, compute_policy_hmac  # noqa: E402


def _make_signed_policy(secret: str, **overrides) -> dict:
    pol = {
        "policy_id": "pol_proxy_1",
        "policy_version": 1,
        "child_id": "child_01",
        "age_group": "6-11",
        "daily_quota_weekday_min": 90,
        "daily_quota_weekend_min": 120,
        "schedule_matrix_7x48": [[1] * 48 for _ in range(7)],
        "blocked_apps": [],
        "allowed_apps": [],
        "blocked_categories": [],
        "custom_blocked_domains": ["blocked-site.test"],
        "allowed_domains": [],
        "blocked_url_paths": ["example.test/shorts", "video.test/games"],
        "permanent_whitelist_domains": ["111.gov.vn", "moet.gov.vn"],
        "safesearch_enforced": True,
        "parent_pause_until": None,
    }
    pol.update(overrides)
    pol["signature_hmac"] = compute_policy_hmac(pol, secret)
    return pol


def test_http_path_proxy_engine_blocks_path_preserves_nt2_and_nt6(tmp_path: Path) -> None:
    store = LocalStore(tmp_path / "agent.db")
    store.set_state("device_id", "dev_01")
    store.set_state("child_id", "child_01")
    secret = "test-secret-123"
    enforcer = PolicyEnforcer(store, secret)
    assert enforcer.apply_policy(_make_signed_policy(secret))

    blocks: list[tuple[str, str]] = []
    engine = HttpPathProxyEngine(store, enforcer, on_block=lambda s, r: blocks.append((s, r)))

    # Đường dẫn bình thường trên example.test vẫn được phép
    allowed, _, _ = engine.check_request("www.example.test", "/hoc-bai/toan")
    assert allowed is True

    # Đường dẫn trùng prefix /shorts (kể cả subdomain) bị chặn, nhưng /shortstory KHÔNG bị chặn nhầm
    allowed, reason, pid = engine.check_request("m.example.test", "/shorts/video123?secret=abc")
    assert allowed is False and pid == "pol_proxy_1" and reason
    allowed_similar, _, _ = engine.check_request("example.test", "/shortstory/page1")
    assert allowed_similar is True

    # NT2: sự kiện chỉ lưu SLD, tuyệt đối không lưu /shorts/video123?secret=abc
    pending = store.get_pending_events()
    assert len(pending) == 1
    assert pending[0]["type"] == "blocked_domain"
    assert pending[0]["subject"] == "example.test"
    assert "shorts" not in pending[0]["subject"]
    assert "secret" not in pending[0]["subject"]
    assert blocks[0][0] == "example.test"

    # NT6 luôn ưu tiên kể cả khi có cấu hình chặn
    enforcer.apply_policy(
        _make_signed_policy(secret, policy_version=2, blocked_url_paths=["111.gov.vn/tro-giup"])
    )
    allowed_nt6, _, _ = engine.check_request("111.gov.vn", "/tro-giup")
    assert allowed_nt6 is True
    assert enforcer.has_path_rules_for_host("111.gov.vn") is False

    # F4: khi phụ huynh đang tạm nghỉ 2 giờ -> cho phép đi qua
    future = (datetime.now(timezone.utc) + timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    enforcer.apply_policy(_make_signed_policy(secret, policy_version=3, parent_pause_until=future))
    allowed_paused, _, _ = engine.check_request("blocked-site.test", "/")
    assert allowed_paused is True
    store.close()


def test_local_http_proxy_server_blocks_403_and_forwards_allowed(tmp_path: Path) -> None:
    class UpstreamHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def do_GET(self):  # noqa: N802
            body = f"UPSTREAM_OK:{self.path}".encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    upstream = ThreadingHTTPServer(("127.0.0.1", 0), UpstreamHandler)
    up_port = upstream.server_address[1]
    t = threading.Thread(target=upstream.serve_forever, daemon=True)
    t.start()

    store = LocalStore(tmp_path / "agent.db")
    secret = "test-secret-456"
    enforcer = PolicyEnforcer(store, secret)
    enforcer.apply_policy(
        _make_signed_policy(secret, blocked_url_paths=["localhost/blocked", "127.0.0.1/blocked"])
    )
    # Lưu ý: 127.0.0.1 không phải domain chuẩn nên test bằng blocked_url_paths matching directly
    engine = HttpPathProxyEngine(store, enforcer)
    proxy = LocalHttpProxyServer(engine, enforcer, host="127.0.0.1", port=0)
    proxy.start()
    try:
        # 1) Request đường dẫn bị chặn -> HTTP 403 tiếng Việt (NT4)
        with socket.create_connection(("127.0.0.1", proxy.bound_port), timeout=3.0) as sock:
            sock.sendall(
                f"GET http://localhost:{up_port}/blocked/sub HTTP/1.1\r\nHost: localhost:{up_port}\r\n\r\n".encode()
            )
            resp = b""
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                resp += chunk
        text = resp.decode("utf-8", errors="replace")
        assert "403 Forbidden" in text
        assert "pol_proxy_1" in text

        # 2) Request đường dẫn hợp lệ -> chuyển tiếp tới upstream và nhận 200
        with socket.create_connection(("127.0.0.1", proxy.bound_port), timeout=3.0) as sock:
            sock.sendall(
                f"GET http://127.0.0.1:{up_port}/allowed/lesson HTTP/1.1\r\nHost: 127.0.0.1:{up_port}\r\n\r\n".encode()
            )
            resp2 = b""
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                resp2 += chunk
        text2 = resp2.decode("utf-8", errors="replace")
        assert "200 OK" in text2
        assert "UPSTREAM_OK:/allowed/lesson" in text2
    finally:
        proxy.stop()
        upstream.shutdown()
        upstream.server_close()
        store.close()


def test_local_https_selective_tls_inspection_with_lab_ca(tmp_path: Path) -> None:
    import ssl

    ca_crt = AGENT_DIR / "certs" / "ca.crt"
    ca_key = AGENT_DIR / "certs" / "ca.key"
    srv_crt = AGENT_DIR / "certs" / "server.crt"
    srv_key = AGENT_DIR / "certs" / "server.key"
    if not all(p.is_file() for p in (ca_crt, ca_key, srv_crt, srv_key)):
        return

    class HttpsHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def do_GET(self):  # noqa: N802
            body = f"TLS_OK:{self.path}".encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    upstream = ThreadingHTTPServer(("127.0.0.1", 0), HttpsHandler)
    up_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    up_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    up_ctx.load_cert_chain(str(srv_crt), str(srv_key))
    upstream.socket = up_ctx.wrap_socket(upstream.socket, server_side=True)
    up_port = upstream.server_address[1]
    threading.Thread(target=upstream.serve_forever, daemon=True).start()

    store = LocalStore(tmp_path / "agent_tls.db")
    secret = "test-tls-secret"
    enforcer = PolicyEnforcer(store, secret)
    enforcer.apply_policy(_make_signed_policy(secret, blocked_url_paths=["localhost/secret-games"]))
    engine = HttpPathProxyEngine(store, enforcer)
    proxy = LocalHttpProxyServer(
        engine,
        enforcer,
        host="127.0.0.1",
        port=0,
        enable_https_inspection=True,
        ca_cert_path=ca_crt,
        ca_key_path=ca_key,
        upstream_ca_path=ca_crt,
    )
    proxy.start()
    try:
        cli_ctx = ssl.create_default_context(cafile=str(ca_crt))
        cli_ctx.minimum_version = ssl.TLSVersion.TLSv1_2

        def call_https(path: str) -> str:
            with socket.create_connection(("127.0.0.1", proxy.bound_port), timeout=5.0) as sock:
                sock.sendall(
                    f"CONNECT localhost:{up_port} HTTP/1.1\r\nHost: localhost:{up_port}\r\n\r\n".encode()
                )
                assert b"200 Connection Established" in sock.recv(4096)
                with cli_ctx.wrap_socket(sock, server_hostname="localhost") as ts:
                    ts.sendall(f"GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n".encode())
                    out = b""
                    while True:
                        chunk = ts.recv(4096)
                        if not chunk:
                            break
                        out += chunk
                    return out.decode("utf-8", errors="replace")

        blk = call_https("/secret-games/play?token=xyz")
        ok = call_https("/math/lesson1")
        assert "403 Forbidden" in blk and "pol_proxy_1" in blk
        assert "200 OK" in ok and "TLS_OK:/math/lesson1" in ok
        events = store.get_pending_events()
        assert len(events) == 1 and events[0]["subject"] == "localhost"
    finally:
        proxy.stop()
        upstream.shutdown()
        upstream.server_close()
        store.close()
