"""Unit tests cho agent.src.dns_proxy."""

from pathlib import Path
import socket
import sys
import time

from dnslib import A, DNSRecord, QTYPE, RCODE, RR

AGENT_DIR = Path(__file__).resolve().parents[2] / "agent"
if str(AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(AGENT_DIR))

from src.dns_proxy import DNSProxyEngine, LocalDNSProxyServer  # noqa: E402
from src.local_store import LocalStore  # noqa: E402
from src.policy_enforcer import PolicyEnforcer, compute_policy_hmac  # noqa: E402

SECRET = "test-secret"


def fake_upstream(raw_query: bytes) -> bytes:
    req = DNSRecord.parse(raw_query)
    rep = req.reply()
    rep.add_answer(RR(req.q.qname, QTYPE.A, rdata=A("93.184.216.34"), ttl=60))
    return rep.pack()


def make_engine(tmp_path: Path):
    store = LocalStore(tmp_path / "dns.db")
    store.set_state("device_id", "dev_01")
    store.set_state("child_id", "child_01")
    enforcer = PolicyEnforcer(store, SECRET)
    pol = {
        "policy_id": "pol_01",
        "policy_version": 1,
        "child_id": "child_01",
        "custom_blocked_domains": ["example-game.com"],
        "permanent_whitelist_domains": ["111.gov.vn"],
        "safesearch_enforced": True,
    }
    pol["signature_hmac"] = compute_policy_hmac(pol, SECRET)
    enforcer.apply_policy(pol)
    engine = DNSProxyEngine(
        store,
        enforcer,
        category_blocked_domains={"social-sim.example"},
        upstream_fn=fake_upstream,
    )
    return store, engine


def test_dns_blocks_domain_and_subdomain_and_allows_nt6(tmp_path: Path) -> None:
    store, engine = make_engine(tmp_path)

    # Subdomain của domain bị chặn -> NXDOMAIN + ghi event
    q_blocked = DNSRecord.question("play.example-game.com", "A").pack()
    resp_blocked = DNSRecord.parse(engine.handle_query(q_blocked))
    assert resp_blocked.header.rcode == RCODE.NXDOMAIN

    events = store.get_pending_events()
    assert len(events) == 1
    assert events[0]["type"] == "blocked_domain"
    assert events[0]["subject"] == "example-game.com"

    # Whitelist NT6 -> cho phép forward
    q_nt6 = DNSRecord.question("111.gov.vn", "A").pack()
    resp_nt6 = DNSRecord.parse(engine.handle_query(q_nt6))
    assert resp_nt6.header.rcode == RCODE.NOERROR
    assert len(resp_nt6.rr) == 1
    store.close()


def test_dns_enforces_safesearch_and_blocks_doh(tmp_path: Path) -> None:
    store, engine = make_engine(tmp_path)

    # SafeSearch cho www.google.com -> CNAME forcesafesearch.google.com KÈM bản ghi A để trình duyệt phân giải được IP
    q_google = DNSRecord.question("www.google.com", "A").pack()
    resp_google = DNSRecord.parse(engine.handle_query(q_google))
    assert resp_google.header.rcode == RCODE.NOERROR
    assert any(r.rtype == QTYPE.CNAME and "forcesafesearch.google.com" in str(r.rdata) for r in resp_google.rr)
    assert any(
        r.rtype == QTYPE.A and str(r.rname).rstrip(".") == "forcesafesearch.google.com"
        for r in resp_google.rr
    )

    # SafeSearch truy vấn CNAME thuần -> chỉ trả CNAME đích
    q_bing_cname = DNSRecord.question("www.bing.com", "CNAME").pack()
    resp_bing_cname = DNSRecord.parse(engine.handle_query(q_bing_cname))
    assert resp_bing_cname.header.rcode == RCODE.NOERROR
    assert any(r.rtype == QTYPE.CNAME and "strict.bing.com" in str(r.rdata) for r in resp_bing_cname.rr)

    # DoH canary & DoH endpoint -> NXDOMAIN
    q_canary = DNSRecord.question("use-application-dns.net", "A").pack()
    assert DNSRecord.parse(engine.handle_query(q_canary)).header.rcode == RCODE.NXDOMAIN

    q_doh = DNSRecord.question("dns.google", "A").pack()
    assert DNSRecord.parse(engine.handle_query(q_doh)).header.rcode == RCODE.NXDOMAIN
    store.close()


def test_local_udp_dns_server_roundtrip(tmp_path: Path) -> None:
    store, engine = make_engine(tmp_path)
    srv = LocalDNSProxyServer(engine, host="127.0.0.1", port=0)
    srv.start()
    try:
        q = DNSRecord.question("edu.example.org", "A").pack()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(2.0)
            s.sendto(q, ("127.0.0.1", srv.bound_port))
            data, _ = s.recvfrom(4096)
        resp = DNSRecord.parse(data)
        assert resp.header.rcode == RCODE.NOERROR
    finally:
        srv.stop()
        store.close()


def test_dns_multipart_sld_query_dedup_and_nt6_upstream_error(tmp_path: Path) -> None:
    def failing_upstream(_raw: bytes) -> bytes:
        raise OSError("network unreachable")

    store = LocalStore(tmp_path / "dns_adv.db")
    store.set_state("device_id", "dev_01")
    store.set_state("child_id", "child_01")
    enforcer = PolicyEnforcer(store, SECRET)
    pol = {
        "policy_id": "pol_01",
        "policy_version": 1,
        "child_id": "child_01",
        "permanent_whitelist_domains": ["111.gov.vn"],
    }
    pol["signature_hmac"] = compute_policy_hmac(pol, SECRET)
    enforcer.apply_policy(pol)

    # Nhánh NT6 gặp lỗi mạng không làm crash -> trả SERVFAIL và vẫn log domain_query chuẩn .edu.vn
    engine = DNSProxyEngine(
        store,
        enforcer,
        upstream_fn=failing_upstream,
        log_allowed_queries=True,
        query_log_cooldown_sec=60.0,
    )
    q_edu = DNSRecord.question("portal.truonghoc.edu.vn", "A").pack()
    assert DNSRecord.parse(engine.handle_query(q_edu)).header.rcode == RCODE.SERVFAIL
    # Truy vấn lặp lại cùng tên miền cấp 2 trong 60s -> không nhân bản sự kiện
    assert DNSRecord.parse(engine.handle_query(q_edu)).header.rcode == RCODE.SERVFAIL

    q_nt6 = DNSRecord.question("111.gov.vn", "A").pack()
    assert DNSRecord.parse(engine.handle_query(q_nt6)).header.rcode == RCODE.SERVFAIL

    events = store.get_pending_events()
    subjects = [e["subject"] for e in events]
    assert subjects == ["truonghoc.edu.vn", "111.gov.vn"]
    assert all(e["type"] == "domain_query" for e in events)
    store.close()


def test_local_udp_dns_server_survives_client_disconnect(tmp_path: Path) -> None:
    """Client đóng socket UDP sớm (gây ICMP Port Unreachable / WinError 10054) không làm chết DNS server."""
    store, engine = make_engine(tmp_path)
    srv = LocalDNSProxyServer(engine, host="127.0.0.1", port=0)
    srv.start()
    try:
        q_drop = DNSRecord.question("roblox.com", "A").pack()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s_drop:
            s_drop.sendto(q_drop, ("127.0.0.1", srv.bound_port))
        time.sleep(0.05)  # Đảm bảo phản hồi UDP va vào cổng đã đóng và sinh ICMP Port Unreachable

        # Gửi tiếp truy vấn mới sau khi socket trước đã đóng -> server vẫn phản hồi bình thường
        q_ok = DNSRecord.question("edu.example.org", "A").pack()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s_ok:
            s_ok.settimeout(2.0)
            s_ok.sendto(q_ok, ("127.0.0.1", srv.bound_port))
            data, _ = s_ok.recvfrom(4096)
        resp = DNSRecord.parse(data)
        assert resp.header.rcode == RCODE.NOERROR
    finally:
        srv.stop()
        store.close()


def test_dns_parent_pause_uses_corrected_server_utc_time(tmp_path: Path) -> None:
    """Chế độ tạm nghỉ 2 giờ trên DNS Proxy dùng giờ UTC hiệu chỉnh theo server thay vì giờ máy."""
    from datetime import datetime, timedelta, timezone

    store = LocalStore(tmp_path / "dns_pause.db")
    store.set_state("device_id", "dev_01")
    store.set_state("child_id", "child_01")
    enforcer = PolicyEnforcer(store, SECRET)

    real_now = datetime.now(timezone.utc)
    pause_until = real_now + timedelta(minutes=30)
    pol = {
        "policy_id": "pol_pause",
        "policy_version": 1,
        "child_id": "child_01",
        "custom_blocked_domains": ["example-game.com"],
        "parent_pause_until": pause_until.isoformat(),
    }
    pol["signature_hmac"] = compute_policy_hmac(pol, SECRET)
    assert enforcer.apply_policy(pol)

    server_utc = [real_now]
    engine = DNSProxyEngine(
        store,
        enforcer,
        upstream_fn=fake_upstream,
        now_utc_fn=lambda: server_utc[0],
    )

    q_blocked = DNSRecord.question("play.example-game.com", "A").pack()
    # Đang trong thời gian tạm nghỉ (giờ server < pause_until) -> cho phép forward
    assert DNSRecord.parse(engine.handle_query(q_blocked)).header.rcode == RCODE.NOERROR

    # Giờ server đã vượt quá pause_until (dù đồng hồ Windows bị lùi) -> chặn lại ngay
    server_utc[0] = pause_until + timedelta(seconds=10)
    assert DNSRecord.parse(engine.handle_query(q_blocked)).header.rcode == RCODE.NXDOMAIN
    store.close()
