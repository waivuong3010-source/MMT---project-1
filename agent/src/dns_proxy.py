"""DNS Proxy cục bộ (127.0.0.1:53) chặn tên miền, ép SafeSearch và đối phó DoH."""

from __future__ import annotations

from collections.abc import Callable
import socket
import threading

from dnslib import CNAME, DNSRecord, QTYPE, RCODE, RR

from src.local_store import LocalStore
from src.policy_enforcer import PolicyEnforcer

# Tên miền canary trình duyệt dùng để kiểm tra DoH -> trả NXDOMAIN để ép dùng DNS hệ thống
DOH_CANARY_DOMAINS: frozenset[str] = frozenset({
    "use-application-dns.net",
    "mask.icloud.com",
    "mask-h2.icloud.com",
})

# Các endpoint DoH phổ biến bị chặn để ngăn vượt rào DNS
DOH_ENDPOINT_DOMAINS: frozenset[str] = frozenset({
    "dns.google",
    "dns.google.com",
    "cloudflare-dns.com",
    "mozilla.cloudflare-dns.com",
    "doh.opendns.com",
    "dns.quad9.net",
    "dns.adguard.com",
    "dns.adguard-dns.com",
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


def _extract_second_level_domain(domain: str) -> str:
    """Chuẩn hóa domain để ghi sự kiện (F3/NT2: không lưu path/URL đầy đủ)."""
    parts = [p for p in domain.strip().lower().rstrip(".").split(".") if p]
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return ".".join(parts)


def forward_dns_udp(raw_query: bytes, upstream: tuple[str, int] = ("8.8.8.8", 53), timeout: float = 2.0) -> bytes:
    """Chuyển tiếp gói tin DNS UDP lên upstream resolver."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(raw_query, upstream)
        data, _ = sock.recvfrom(4096)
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
    ) -> None:
        self._store = store
        self._enforcer = enforcer
        self._category_domains = category_blocked_domains or set()
        self._upstream_fn = upstream_fn or forward_dns_udp
        self._on_block = on_block

    def set_category_domains(self, domains: set[str]) -> None:
        self._category_domains = {d.strip().lower().rstrip(".") for d in domains if d.strip()}

    def _log_blocked(self, qname: str, reason: str) -> None:
        policy = self._enforcer.current_policy or {}
        device_id = self._store.get_state("device_id", "unknown") or "unknown"
        child_id = self._store.get_state("child_id", policy.get("child_id", "unknown")) or "unknown"
        policy_id = policy.get("policy_id", "unknown")

        self._store.enqueue_event({
            "device_id": device_id,
            "child_id": child_id,
            "type": "blocked_domain",
            "subject": _extract_second_level_domain(qname),
            "duration_sec": 0,
            "policy_id": policy_id,
        })
        if self._on_block:
            self._on_block(qname, reason)

    def handle_query(self, raw_query: bytes) -> bytes:
        """Nhận gói tin DNS thô, áp dụng luật lọc/SafeSearch/DoH và trả gói tin phản hồi."""
        request = DNSRecord.parse(raw_query)
        qname = str(request.q.qname).rstrip(".").lower()
        qtype = request.q.qtype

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
            return self._upstream_fn(raw_query)

        # 3. Chặn theo chính sách (domain + subdomain)
        if self._enforcer.is_domain_blocked(qname, self._category_domains):
            self._log_blocked(qname, "Tên miền thuộc danh mục hoặc danh sách bị phụ huynh chặn.")
            reply = request.reply()
            reply.header.rcode = RCODE.NXDOMAIN
            return reply.pack()

        # 4. Cưỡng chế SafeSearch (nếu bật trong policy)
        policy = self._enforcer.current_policy
        if policy and policy.get("safesearch_enforced") and qname in SAFESEARCH_CNAME_MAP:
            if qtype in (QTYPE.A, QTYPE.AAAA, QTYPE.CNAME):
                target_cname = SAFESEARCH_CNAME_MAP[qname]
                reply = request.reply()
                reply.add_answer(
                    RR(request.q.qname, QTYPE.CNAME, rdata=CNAME(target_cname), ttl=300)
                )
                return reply.pack()

        # 5. Chuyển tiếp bình thường lên upstream DNS
        try:
            return self._upstream_fn(raw_query)
        except OSError:
            reply = request.reply()
            reply.header.rcode = RCODE.SERVFAIL
            return reply.pack()


class LocalDNSProxyServer:
    """UDP DNS Proxy lắng nghe tại 127.0.0.1:53."""

    def __init__(
        self,
        engine: DNSProxyEngine,
        host: str = "127.0.0.1",
        port: int = 53,
    ) -> None:
        self._engine = engine
        self._host = host
        self._port = port
        self._sock: socket.socket | None = None
        self._running = False
        self._thread: threading.Thread | None = None

    @property
    def bound_port(self) -> int:
        if self._sock is None:
            return self._port
        return int(self._sock.getsockname()[1])

    def start(self) -> None:
        if self._running:
            return
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.bind((self._host, self._port))
        self._sock.settimeout(0.5)
        self._running = True
        self._thread = threading.Thread(target=self._serve_loop, daemon=True)
        self._thread.start()

    def _serve_loop(self) -> None:
        assert self._sock is not None
        while self._running:
            try:
                data, addr = self._sock.recvfrom(4096)
            except TimeoutError:
                continue
            except OSError:
                break
            threading.Thread(
                target=self._respond,
                args=(data, addr),
                daemon=True,
            ).start()

    def _respond(self, data: bytes, addr: tuple[str, int]) -> None:
        assert self._sock is not None
        try:
            resp = self._engine.handle_query(data)
            self._sock.sendto(resp, addr)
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
