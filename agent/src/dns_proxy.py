"""DNS Proxy cục bộ (127.0.0.1:53) chặn tên miền, ép SafeSearch và đối phó DoH."""

from __future__ import annotations

from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import os
import socket
import sys
import threading
import time

from dnslib import CNAME, DNSError, DNSRecord, QTYPE, RCODE, RR

from src.local_store import LocalStore
from src.policy_enforcer import PolicyEnforcer

# Tên miền canary trình duyệt/OS dùng để kiểm tra DoH/DDR -> trả NXDOMAIN để ép dùng DNS hệ thống
DOH_CANARY_DOMAINS: frozenset[str] = frozenset({
    "use-application-dns.net",
    "mask.icloud.com",
    "mask-h2.icloud.com",
    "_dns.resolver.arpa",
})

# Các endpoint DoH phổ biến bị chặn để ngăn vượt rào DNS
DOH_ENDPOINT_DOMAINS: frozenset[str] = frozenset({
    "dns.google",
    "dns.google.com",
    "cloudflare-dns.com",
    "mozilla.cloudflare-dns.com",
    "chrome.cloudflare-dns.com",
    "security.cloudflare-dns.com",
    "family.cloudflare-dns.com",
    "one.one.one.one",
    "doh.opendns.com",
    "dns.umbrella.com",
    "dns.quad9.net",
    "dns9.quad9.net",
    "dns.adguard.com",
    "dns.adguard-dns.com",
    "dns.nextdns.io",
    "doh.cleanbrowsing.org",
    "dns.mullvad.net",
    "doh.sb",
    "doh.dns.sb",
    "freedns.controld.com",
})

# Ánh xạ SafeSearch qua CNAME theo chuẩn các nhà cung cấp
SAFESEARCH_CNAME_MAP: dict[str, str] = {
    "www.google.com": "forcesafesearch.google.com",
    "google.com": "forcesafesearch.google.com",
    "www.google.com.vn": "forcesafesearch.google.com",
    "www.bing.com": "strict.bing.com",
    "bing.com": "strict.bing.com",
    "www.youtube.com": "restrictmoderate.youtube.com",
    "m.youtube.com": "restrictmoderate.youtube.com",
}

_MULTI_PART_SUFFIXES: frozenset[str] = frozenset({
    "com.vn", "edu.vn", "gov.vn", "net.vn", "org.vn", "ac.vn", "info.vn", "name.vn",
    "health.vn", "int.vn", "biz.vn", "pro.vn",
    "co.uk", "ac.uk", "gov.uk", "org.uk", "com.au", "edu.au", "co.jp", "com.sg", "edu.sg",
    "org.in", "co.in", "ac.in", "edu.in", "gov.in", "com.br", "co.kr", "or.kr", "com.cn",
    "edu.cn", "com.tw", "edu.tw", "co.th", "ac.th", "com.my", "edu.my", "com.ph", "co.id",
    "ac.id", "co.nz", "github.io", "gitlab.io", "blogspot.com", "web.app",
    "firebaseapp.com", "herokuapp.com", "vercel.app", "netlify.app",
    "pages.dev", "azurewebsites.net", "cloudfront.net",
})


def _extract_second_level_domain(domain: str) -> str:
    """Chuẩn hóa domain để ghi sự kiện (F3/NT2: không lưu path/URL đầy đủ)."""
    parts = [p for p in domain.strip().lower().rstrip(".").split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    last_two = ".".join(parts[-2:])
    if last_two in _MULTI_PART_SUFFIXES:
        return ".".join(parts[-3:])
    return last_two


def forward_dns_udp(
    raw_query: bytes,
    upstream: tuple[str, int] | None = None,
    timeout: float = 2.0,
) -> bytes:
    """Chuyển tiếp gói tin DNS UDP lên upstream resolver, đối chiếu IP đích và TXID."""
    target = upstream or (os.environ.get("OGK_UPSTREAM_DNS", "8.8.8.8"), 53)
    expected_txid = raw_query[:2]
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(raw_query, target)
        deadline = time.monotonic() + timeout
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError("DNS upstream timeout")
            sock.settimeout(rem)
            data, peer = sock.recvfrom(4096)
            if peer[0] == target[0] and len(data) >= 2 and data[:2] == expected_txid:
                return data


class DNSProxyEngine:
    """Xử lý logic gói tin DNS độc lập với socket để dễ kiểm thử và tái sử dụng."""

    def __init__(
        self,
        store: LocalStore,
        enforcer: PolicyEnforcer,
        category_blocked_domains: set[str] | None = None,
        upstream_fn: Callable[[bytes], bytes] | None = None,
        on_block: Callable[[str, str], None] | None = None,
        log_allowed_queries: bool = False,
        query_log_cooldown_sec: float = 60.0,
        now_utc_fn: Callable[[], datetime] | None = None,
    ) -> None:
        self._store = store
        self._enforcer = enforcer
        self._category_domains = category_blocked_domains or set()
        self._upstream_fn = upstream_fn or forward_dns_udp
        self._on_block = on_block
        self._log_allowed_queries = log_allowed_queries
        self._query_log_cooldown_sec = query_log_cooldown_sec
        self._now_utc_fn = now_utc_fn
        self._last_query_logged: dict[str, float] = {}
        self._last_block_notified: dict[str, float] = {}
        self._lock = threading.Lock()

    def set_category_domains(self, domains: set[str]) -> None:
        with self._lock:
            self._category_domains = {d.strip().lower().rstrip(".") for d in domains if d.strip()}

    def _enqueue_domain_event(self, event_type: str, qname: str) -> None:
        policy = self._enforcer.current_policy or {}
        device_id = self._store.get_state("device_id", "unknown") or "unknown"
        child_id = self._store.get_state("child_id", policy.get("child_id", "unknown")) or "unknown"
        policy_id = policy.get("policy_id", "unknown")
        ts_dt = self._now_utc_fn() if self._now_utc_fn is not None else datetime.now(timezone.utc)

        self._store.enqueue_event({
            "ts": ts_dt.astimezone(timezone.utc).isoformat(),
            "device_id": device_id,
            "child_id": child_id,
            "type": event_type,
            "subject": _extract_second_level_domain(qname),
            "duration_sec": 0,
            "policy_id": policy_id,
        })

    def _log_blocked(self, qname: str, reason: str) -> None:
        self._enqueue_domain_event("blocked_domain", qname)
        if not self._on_block:
            return
        # Chống bão thông báo khi trình duyệt retry hàng chục gói DNS trong vài giây
        sld = _extract_second_level_domain(qname) or qname
        now = time.monotonic()
        with self._lock:
            if len(self._last_block_notified) > 1000:
                cutoff = now - 30.0
                self._last_block_notified = {k: t for k, t in self._last_block_notified.items() if t >= cutoff}
            last = self._last_block_notified.get(sld, 0.0)
            if (now - last) < 5.0:
                return
            self._last_block_notified[sld] = now
        self._on_block(qname, reason)

    def _log_allowed(self, qname: str) -> None:
        if not self._log_allowed_queries:
            return
        sld = _extract_second_level_domain(qname)
        if not sld:
            return
        now = time.monotonic()
        with self._lock:
            if len(self._last_query_logged) > 2000:
                cutoff = now - max(self._query_log_cooldown_sec, 60.0)
                self._last_query_logged = {k: t for k, t in self._last_query_logged.items() if t >= cutoff}
            last = self._last_query_logged.get(sld, 0.0)
            if (now - last) < self._query_log_cooldown_sec:
                return
            self._last_query_logged[sld] = now
        self._enqueue_domain_event("domain_query", qname)

    def _forward_or_servfail(self, request: DNSRecord, raw_query: bytes) -> bytes:
        try:
            return self._upstream_fn(raw_query)
        except OSError:
            reply = request.reply()
            reply.header.rcode = RCODE.SERVFAIL
            return reply.pack()

    def handle_query(self, raw_query: bytes) -> bytes:
        """Nhận gói tin DNS thô, áp dụng luật lọc/SafeSearch/DoH và trả gói tin phản hồi."""
        try:
            request = DNSRecord.parse(raw_query)
        except DNSError:
            if len(raw_query) >= 2:
                err = DNSRecord()
                err.header.id = int.from_bytes(raw_query[:2], "big")
                err.header.qr = 1
                err.header.rcode = RCODE.FORMERR
                return err.pack()
            raise
        if not request.questions:
            reply = request.reply()
            reply.header.rcode = RCODE.FORMERR
            return reply.pack()
        qname = str(request.q.qname).rstrip(".").lower()
        qtype = request.q.qtype

        # 0. Chế độ 'tạm nghỉ của phụ huynh' 2 giờ (F4): dùng giờ UTC đã hiệu chỉnh theo Server (M6)
        now_utc = self._now_utc_fn() if self._now_utc_fn is not None else None
        paused, _ = self._enforcer.is_parent_paused(now_utc)
        if paused:
            return self._forward_or_servfail(request, raw_query)

        # 1. Đối phó DoH: trả NXDOMAIN cho canary và chặn endpoint DoH
        if qname in DOH_CANARY_DOMAINS:
            reply = request.reply()
            reply.header.rcode = RCODE.NXDOMAIN
            return reply.pack()

        if any(qname == d or qname.endswith(f".{d}") for d in DOH_ENDPOINT_DOMAINS):
            self._log_blocked(qname, "Chặn điểm cuối DNS-over-HTTPS (DoH) để bảo vệ bộ lọc.")
            reply = request.reply()
            reply.header.rcode = RCODE.NXDOMAIN
            return reply.pack()

        # 2. Bảo vệ whitelist vĩnh viễn NT6 (luôn cho phép)
        if self._enforcer.is_domain_whitelisted(qname):
            self._log_allowed(qname)
            return self._forward_or_servfail(request, raw_query)

        # 3. Chặn theo chính sách (domain + subdomain)
        with self._lock:
            cat_domains = set(self._category_domains)
        if self._enforcer.is_domain_blocked(qname, cat_domains):
            self._log_blocked(qname, "Tên miền thuộc danh mục hoặc danh sách bị phụ huynh chặn.")
            reply = request.reply()
            reply.header.rcode = RCODE.NXDOMAIN
            return reply.pack()

        # 4. Cưỡng chế SafeSearch (nếu bật trong policy)
        policy = self._enforcer.current_policy
        if policy and policy.get("safesearch_enforced") and qname in SAFESEARCH_CNAME_MAP:
            # Chặn HTTPS/SVCB (qtype 65/64) trả rỗng để trình duyệt dùng A/AAAA qua CNAME SafeSearch
            if qtype in (64, 65):
                reply = request.reply()
                reply.header.ra = 1
                reply.header.rcode = RCODE.NOERROR
                return reply.pack()
            if qtype in (QTYPE.A, QTYPE.AAAA, QTYPE.CNAME):
                target_cname = SAFESEARCH_CNAME_MAP[qname]
                reply = request.reply()
                reply.header.ra = 1
                reply.add_answer(
                    RR(request.q.qname, QTYPE.CNAME, rdata=CNAME(target_cname), ttl=300)
                )
                if qtype in (QTYPE.A, QTYPE.AAAA):
                    sub_query = DNSRecord.question(target_cname, QTYPE[qtype]).pack()
                    try:
                        sub_resp = DNSRecord.parse(self._upstream_fn(sub_query))
                    except (OSError, DNSError):
                        err_reply = request.reply()
                        err_reply.header.rcode = RCODE.SERVFAIL
                        self._log_allowed(qname)
                        return err_reply.pack()
                    reply.header.rcode = sub_resp.header.rcode
                    for rr in sub_resp.rr:
                        reply.add_answer(rr)
                    for rr in sub_resp.auth:
                        reply.add_auth(rr)
                self._log_allowed(qname)
                return reply.pack()

        # 5. Chuyển tiếp bình thường lên upstream DNS
        self._log_allowed(qname)
        return self._forward_or_servfail(request, raw_query)


def _disable_udp_connreset(sock: socket.socket) -> None:
    """Tắt SIO_UDP_CONNRESET trên Windows để ICMP Port Unreachable không làm rớt vòng lặp UDP."""
    if sys.platform != "win32":
        return
    try:
        import ctypes
        from ctypes import wintypes

        sio_udp_connreset = 0x9800000C
        flag = wintypes.DWORD(0)
        returned = wintypes.DWORD(0)
        ctypes.windll.ws2_32.WSAIoctl(
            ctypes.c_size_t(sock.fileno()),
            wintypes.DWORD(sio_udp_connreset),
            ctypes.byref(flag),
            wintypes.DWORD(ctypes.sizeof(flag)),
            None,
            wintypes.DWORD(0),
            ctypes.byref(returned),
            None,
            None,
        )
    except Exception:
        pass


class LocalDNSProxyServer:
    """UDP DNS Proxy lắng nghe tại 127.0.0.1:53."""

    def __init__(
        self,
        engine: DNSProxyEngine,
        host: str = "127.0.0.1",
        port: int = 53,
        max_workers: int = 32,
    ) -> None:
        self._engine = engine
        self._host = host
        self._port = port
        self._max_workers = max(4, int(max_workers))
        self._sock: socket.socket | None = None
        self._running = False
        self._thread: threading.Thread | None = None
        self._executor: ThreadPoolExecutor | None = None

    @property
    def bound_port(self) -> int:
        if self._sock is None or not self._running:
            return self._port
        try:
            return int(self._sock.getsockname()[1])
        except OSError:
            return self._port

    def start(self) -> None:
        if self._running:
            return
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.bind((self._host, self._port))
            sock.settimeout(0.5)
            _disable_udp_connreset(sock)
        except OSError:
            sock.close()
            raise
        self._sock = sock
        self._running = True
        self._executor = ThreadPoolExecutor(max_workers=self._max_workers, thread_name_prefix="ogk-dns")
        self._thread = threading.Thread(target=self._serve_loop, daemon=True)
        self._thread.start()

    def _serve_loop(self) -> None:
        assert self._sock is not None
        while self._running:
            try:
                data, addr = self._sock.recvfrom(4096)
            except (TimeoutError, ConnectionResetError):
                continue
            except OSError as exc:
                if getattr(exc, "winerror", None) == 10054 and self._running:
                    continue
                break
            executor = self._executor
            if executor is not None:
                try:
                    executor.submit(self._respond, data, addr)
                except RuntimeError:
                    break

    def _respond(self, data: bytes, addr: tuple[str, int]) -> None:
        sock = self._sock
        if sock is None:
            return
        try:
            resp = self._engine.handle_query(data)
            sock.sendto(resp, addr)
        except Exception:
            pass

    def stop(self) -> None:
        self._running = False
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
        if self._executor is not None:
            self._executor.shutdown(wait=False, cancel_futures=True)
            self._executor = None
