"""HTTP/HTTPS Proxy cục bộ lọc theo đường dẫn (F2 CÓ THÌ TỐT).

- Tuân thủ NT2 (Tối thiểu dữ liệu): khi chặn một đường dẫn, sự kiện ``blocked_domain``
  CHỈ lưu tên miền cấp hai (SLD), TUYỆT ĐỐI không lưu URL đầy đủ hay query string.
- Tuân thủ NT4 (Giải thích rõ): trả trang HTML HTTP 403 nêu rõ lý do, ``policy_id`` và người đặt luật.
- Tuân thủ NT6 (An toàn tuyệt đối): danh sách miễn chặn vĩnh viễn KHÔNG bao giờ bị chặn hay giải mã TLS.
- Tuân thủ F4 (Tạm nghỉ 2 giờ): bỏ qua chặn khi ``enforcer.is_parent_paused()`` đang hiệu lực.
- Với HTTPS ``CONNECT``: chỉ giải mã TLS chọn lọc (lab Root CA) khi ``enable_https_inspection=True``
  VÀ host thực sự có quy tắc trong ``blocked_url_paths``; các tên miền khác đi thẳng qua TCP tunnel.
"""

from __future__ import annotations

from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import html
import ipaddress
import logging
from pathlib import Path
import select
import socket
import ssl
import tempfile
import threading
from urllib.parse import urlsplit

from src.dns_proxy import _extract_second_level_domain
from src.local_store import LocalStore
from src.policy_enforcer import PolicyEnforcer

logger = logging.getLogger("ogk.http_proxy")


def build_blocked_html(subject: str, reason: str, policy_id: str) -> bytes:
    """Trang giải thích tiếng Việt khi chặn truy cập (NT4)."""
    safe_subject = html.escape(subject)
    safe_reason = html.escape(reason)
    safe_policy = html.escape(policy_id)
    body = (
        "<!DOCTYPE html><html lang='vi'><head><meta charset='utf-8'>"
        "<title>OGK — Trang đang tạm khóa</title>"
        "<style>body{font-family:'Segoe UI',sans-serif;background:#f1f5f9;color:#0f172a;"
        "display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:1rem;}"
        ".card{background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:1.5rem 2rem;max-width:520px;}"
        "h1{font-size:1.25rem;margin:0 0 .75rem;color:#dc2626;}p{line-height:1.6;margin:.4rem 0;}"
        "code{background:#f8fafc;padding:.15rem .35rem;border-radius:4px;}</style></head><body>"
        "<div class='card'>"
        f"<h1>Trang web tạm thời bị khóa</h1>"
        f"<p><strong>Đối tượng:</strong> <code>{safe_subject}</code></p>"
        f"<p><strong>Lý do:</strong> {safe_reason}</p>"
        f"<p><strong>Quy định áp dụng:</strong> <code>{safe_policy}</code></p>"
        "<p><strong>Người đặt quy định:</strong> Ba/Mẹ (Phụ huynh)</p>"
        "<p>Nếu em nghĩ trang này bị chặn nhầm, hãy mở biểu tượng OGK ở khay hệ thống và bấm "
        "<strong>\"Em nghĩ trang này bị chặn nhầm\"</strong> để gửi lời nhắn tới Ba/Mẹ nhé.</p>"
        "</div></body></html>"
    )
    return body.encode("utf-8")


def _http_403_response(subject: str, reason: str, policy_id: str) -> bytes:
    body = build_blocked_html(subject, reason, policy_id)
    header = (
        "HTTP/1.1 403 Forbidden\r\n"
        "Content-Type: text/html; charset=utf-8\r\n"
        f"Content-Length: {len(body)}\r\n"
        "Connection: close\r\n"
        "Cache-Control: no-store\r\n\r\n"
    ).encode("ascii")
    return header + body


def _parse_http_head(raw: bytes) -> tuple[str, str, str, list[tuple[str, str]], bytes] | None:
    sep = raw.find(b"\r\n\r\n")
    if sep < 0:
        return None
    head_bytes = raw[:sep]
    rest = raw[sep + 4 :]
    lines = head_bytes.decode("iso-8859-1").split("\r\n")
    if not lines:
        return None
    parts = lines[0].split(" ", 2)
    if len(parts) != 3:
        return None
    method, target, version = parts
    headers: list[tuple[str, str]] = []
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers.append((k.strip(), v.strip()))
    return method, target, version, headers, rest


def _read_http_head(sock: socket.socket, max_bytes: int = 65536) -> bytes:
    buf = b""
    while b"\r\n\r\n" not in buf and len(buf) < max_bytes:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
    return buf


def _split_host_port(host_port: str, default_port: int) -> tuple[str, int]:
    text = host_port.strip()
    if text.startswith("[") and "]" in text:
        host, _, rest = text[1:].partition("]")
        port = int(rest[1:]) if rest.startswith(":") and rest[1:].isdigit() else default_port
        return host.lower(), port
    if ":" in text:
        host, port_str = text.rsplit(":", 1)
        if port_str.isdigit():
            return host.strip().lower().rstrip("."), int(port_str)
    return text.lower().rstrip("."), default_port


def _relay_sockets(a: socket.socket, b: socket.socket, timeout: float = 120.0) -> None:
    sockets = [a, b]
    while sockets:
        try:
            readable, _, _ = select.select(sockets, [], [], timeout)
        except OSError:
            break
        if not readable:
            break
        for src in readable:
            dst = b if src is a else a
            try:
                data = src.recv(16384)
            except OSError:
                return
            if not data:
                sockets.remove(src)
                try:
                    dst.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                continue
            try:
                dst.sendall(data)
            except OSError:
                return


class _LabCertIssuer:
    """Sinh chứng chỉ lá ngắn hạn ký bằng Root CA lab cho TLS inspection chọn lọc (có hạn & giới hạn cache)."""

    MAX_CACHE_SIZE = 256

    def __init__(self, ca_cert_path: Path, ca_key_path: Path) -> None:
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization

        self._ca_cert = x509.load_pem_x509_certificate(ca_cert_path.read_bytes())
        self._ca_key = serialization.load_pem_private_key(ca_key_path.read_bytes(), password=None)
        self._lock = threading.Lock()
        self._cache: dict[str, tuple[ssl.SSLContext, datetime]] = {}

    def server_context_for(self, host: str) -> ssl.SSLContext:
        norm = host.strip().lower().rstrip(".")
        now = datetime.now(timezone.utc)
        with self._lock:
            cached = self._cache.get(norm)
            if cached is not None and cached[1] > now + timedelta(hours=1):
                return cached[0]

            from cryptography import x509
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import rsa
            from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

            key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            expires_at = now + timedelta(days=7)
            subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, norm[:64])])
            try:
                san_entry: x509.GeneralName = x509.IPAddress(ipaddress.ip_address(norm))
            except ValueError:
                san_entry = x509.DNSName(norm)
            cert = (
                x509.CertificateBuilder()
                .subject_name(subject)
                .issuer_name(self._ca_cert.subject)
                .public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(days=1))
                .not_valid_after(expires_at)
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(x509.SubjectAlternativeName([san_entry]), critical=False)
                .add_extension(
                    x509.KeyUsage(
                        digital_signature=True,
                        key_encipherment=True,
                        key_cert_sign=False,
                        crl_sign=False,
                        content_commitment=False,
                        data_encipherment=False,
                        key_agreement=False,
                        encipher_only=False,
                        decipher_only=False,
                    ),
                    critical=True,
                )
                .add_extension(
                    x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
                    critical=False,
                )
                .add_extension(
                    x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
                    critical=False,
                )
                .add_extension(
                    x509.AuthorityKeyIdentifier.from_issuer_public_key(self._ca_key.public_key()),
                    critical=False,
                )
                .sign(self._ca_key, hashes.SHA256())
            )
            cert_pem = cert.public_bytes(serialization.Encoding.PEM)
            key_pem = key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption(),
            )
            with tempfile.NamedTemporaryFile(delete=False, suffix=".crt") as cf, tempfile.NamedTemporaryFile(
                delete=False, suffix=".key"
            ) as kf:
                cf.write(cert_pem)
                kf.write(key_pem)
                cert_file, key_file = Path(cf.name), Path(kf.name)
            try:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                ctx.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
            finally:
                cert_file.unlink(missing_ok=True)
                key_file.unlink(missing_ok=True)
            if len(self._cache) >= self.MAX_CACHE_SIZE:
                oldest_key = next(iter(self._cache))
                self._cache.pop(oldest_key, None)
            self._cache[norm] = (ctx, expires_at)
            return ctx


class HttpPathProxyEngine:
    """Logic quyết định chặn domain/path cho HTTP/HTTPS Proxy (độc lập socket để dễ test)."""

    def __init__(
        self,
        store: LocalStore,
        enforcer: PolicyEnforcer,
        *,
        on_block: Callable[[str, str], None] | None = None,
        now_utc_fn: Callable[[], datetime] | None = None,
    ) -> None:
        self._store = store
        self._enforcer = enforcer
        self._on_block = on_block
        self._now_utc_fn = now_utc_fn or (lambda: datetime.now(timezone.utc))

    def _policy_id(self) -> str:
        pol = self._enforcer.current_policy or {}
        return str(pol.get("policy_id") or self._store.get_state("policy_id") or "unknown")

    def _record_block(self, host: str, reason: str) -> None:
        pol = self._enforcer.current_policy or {}
        sld = _extract_second_level_domain(host)
        self._store.enqueue_event({
            "ts": self._now_utc_fn().astimezone(timezone.utc).isoformat(),
            "device_id": self._store.get_state("device_id", "unknown") or "unknown",
            "child_id": self._store.get_state("child_id", pol.get("child_id", "unknown")) or "unknown",
            "type": "blocked_domain",
            "subject": sld,  # NT2: chỉ lưu SLD, không bao giờ lưu path/URL đầy đủ
            "duration_sec": 0,
            "policy_id": self._policy_id(),
        })
        if self._on_block:
            self._on_block(sld, reason)

    def check_request(self, host: str, path: str = "/") -> tuple[bool, str, str]:
        """Trả về ``(allowed, reason, policy_id)`` cho cặp (host, path)."""
        pid = self._policy_id()
        paused, _ = self._enforcer.is_parent_paused(self._now_utc_fn())
        if paused:
            return True, "", pid
        if self._enforcer.is_domain_whitelisted(host):
            return True, "", pid
        if self._enforcer.is_domain_blocked(host):
            reason = "Tên miền thuộc danh mục hoặc danh sách bị phụ huynh chặn."
            self._record_block(host, reason)
            return False, reason, pid
        if self._enforcer.is_url_path_blocked(host, path):
            reason = "Đường dẫn nội dung này bị tạm khóa theo chính sách lọc URL của phụ huynh."
            self._record_block(host, reason)
            return False, reason, pid
        return True, "", pid


class LocalHttpProxyServer:
    """Forward HTTP/HTTPS Proxy lắng nghe tại ``127.0.0.1:8888``."""

    def __init__(
        self,
        engine: HttpPathProxyEngine,
        enforcer: PolicyEnforcer,
        host: str = "127.0.0.1",
        port: int = 8888,
        *,
        enable_https_inspection: bool = False,
        ca_cert_path: str | Path | None = None,
        ca_key_path: str | Path | None = None,
        upstream_ca_path: str | Path | None = None,
        now_utc_fn: Callable[[], datetime] | None = None,
        blocked_local_ports: frozenset[int] = frozenset({52111}),
        max_workers: int = 64,
    ) -> None:
        self._engine = engine
        self._enforcer = enforcer
        self._host = host
        self._port = port
        self._now_utc_fn = now_utc_fn or (lambda: datetime.now(timezone.utc))
        self._upstream_ca_path = Path(upstream_ca_path) if upstream_ca_path else None
        self._blocked_local_ports = set(blocked_local_ports)
        self._max_workers = max(8, int(max_workers))
        self._issuer: _LabCertIssuer | None = None
        if enable_https_inspection and ca_cert_path and ca_key_path:
            cert_p, key_p = Path(ca_cert_path), Path(ca_key_path)
            if cert_p.is_file() and key_p.is_file():
                self._issuer = _LabCertIssuer(cert_p, key_p)
        self._sock: socket.socket | None = None
        self._running = False
        self._thread: threading.Thread | None = None
        self._executor: ThreadPoolExecutor | None = None

    def _is_forbidden_self_target(self, host: str, port: int) -> bool:
        """Chặn vòng lặp SSRF tới chính cổng IPC/proxy cục bộ (kể cả 0.0.0.0 & IPv4-mapped IPv6)."""
        low = host.strip().lower().strip("[]").rstrip(".")
        is_local = low in ("localhost", "127.0.0.1", "::1", "0.0.0.0", "::")
        if not is_local:
            try:
                ip_obj = ipaddress.ip_address(low)
                if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
                    ip_obj = ip_obj.ipv4_mapped
                is_local = bool(ip_obj.is_loopback or ip_obj.is_unspecified)
            except ValueError:
                is_local = False
        if not is_local:
            return False
        return port in self._blocked_local_ports or port == self.bound_port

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
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((self._host, self._port))
            sock.listen(64)
            sock.settimeout(0.5)
        except OSError:
            sock.close()
            raise
        self._sock = sock
        self._running = True
        self._executor = ThreadPoolExecutor(max_workers=self._max_workers, thread_name_prefix="ogk-proxy")
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()

    def _accept_loop(self) -> None:
        assert self._sock is not None
        while self._running:
            try:
                conn, _ = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            executor = self._executor
            if executor is not None:
                try:
                    executor.submit(self._handle_client, conn)
                except RuntimeError:
                    conn.close()
                    break

    def _handle_client(self, client: socket.socket) -> None:
        client.settimeout(10.0)
        try:
            raw = _read_http_head(client)
            parsed = _parse_http_head(raw)
            if not parsed:
                return
            method, target, version, headers, rest = parsed
            if method.upper() == "CONNECT":
                self._handle_connect(client, target)
            else:
                self._handle_plain_http(client, method, target, version, headers, rest)
        except Exception as exc:
            logger.debug("HTTP proxy client lỗi: %s", exc)
        finally:
            try:
                client.close()
            except OSError:
                pass

    def _handle_plain_http(
        self,
        client: socket.socket,
        method: str,
        target: str,
        version: str,
        headers: list[tuple[str, str]],
        rest: bytes,
    ) -> None:
        host_hdr = next((v for k, v in headers if k.lower() == "host"), "")
        if target.startswith(("http://", "https://")):
            sp = urlsplit(target)
            host = (sp.hostname or "").lower().rstrip(".")
            port = sp.port or (443 if sp.scheme == "https" else 80)
            path = sp.path or "/"
            origin_target = sp.path or "/"
            if sp.query:
                origin_target += "?" + sp.query
        else:
            host, port = _split_host_port(host_hdr, 80)
            sp = urlsplit(target)
            path = sp.path or "/"
            origin_target = target

        if self._is_forbidden_self_target(host, port):
            client.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            return

        # Kiểm tra cả URI host lẫn Host header (chống kỹ thuật lệch Host/URI để vượt lọc)
        hdr_host, _ = _split_host_port(host_hdr, port) if host_hdr else ("", port)
        hosts_to_check = [host] + ([hdr_host] if hdr_host and hdr_host != host else [])
        for check_host in hosts_to_check:
            allowed, reason, pid = self._engine.check_request(check_host, path)
            if not allowed:
                client.sendall(_http_403_response(_extract_second_level_domain(check_host), reason, pid))
                return

        fwd_headers = [
            (k, v)
            for k, v in headers
            if k.lower() not in ("proxy-connection", "proxy-authorization", "connection")
        ]
        fwd_headers.append(("Connection", "close"))
        req_head = (
            f"{method} {origin_target} {version}\r\n"
            + "".join(f"{k}: {v}\r\n" for k, v in fwd_headers)
            + "\r\n"
        ).encode("iso-8859-1")

        with socket.create_connection((host, port), timeout=10.0) as upstream:
            upstream.settimeout(15.0)
            upstream.sendall(req_head + rest)
            while True:
                data = upstream.recv(16384)
                if not data:
                    break
                client.sendall(data)

    def _handle_connect(self, client: socket.socket, target: str) -> None:
        host, port = _split_host_port(target, 443)
        if self._is_forbidden_self_target(host, port):
            client.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            return
        paused, _ = self._enforcer.is_parent_paused(self._now_utc_fn())
        if not paused and not self._enforcer.is_domain_whitelisted(host) and self._enforcer.is_domain_blocked(host):
            reason = "Tên miền thuộc danh mục hoặc danh sách bị phụ huynh chặn."
            self._engine._record_block(host, reason)
            client.sendall(_http_403_response(_extract_second_level_domain(host), reason, self._engine._policy_id()))
            return

        should_inspect = (
            not paused
            and self._issuer is not None
            and self._enforcer.has_path_rules_for_host(host)
        )
        if should_inspect:
            self._handle_inspected_https(client, host, port)
            return

        with socket.create_connection((host, port), timeout=10.0) as upstream:
            client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            _relay_sockets(client, upstream)

    def _handle_inspected_https(self, client: socket.socket, host: str, port: int) -> None:
        assert self._issuer is not None
        client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        srv_ctx = self._issuer.server_context_for(host)
        with srv_ctx.wrap_socket(client, server_side=True) as tls_client:
            tls_client.settimeout(10.0)
            raw = _read_http_head(tls_client)
            parsed = _parse_http_head(raw)
            if not parsed:
                return
            method, target, version, headers, rest = parsed
            path = urlsplit(target).path or "/"
            inner_host_hdr = next((v for k, v in headers if k.lower() == "host"), "")
            inner_host, _ = _split_host_port(inner_host_hdr, port) if inner_host_hdr else ("", port)
            hosts_to_check = [host] + ([inner_host] if inner_host and inner_host != host else [])
            for check_host in hosts_to_check:
                allowed, reason, pid = self._engine.check_request(check_host, path)
                if not allowed:
                    tls_client.sendall(_http_403_response(_extract_second_level_domain(check_host), reason, pid))
                    return

            up_ctx = ssl.create_default_context(
                cafile=str(self._upstream_ca_path) if self._upstream_ca_path else None
            )
            up_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            with socket.create_connection((host, port), timeout=10.0) as raw_up:
                with up_ctx.wrap_socket(raw_up, server_hostname=host) as tls_up:
                    fwd_headers = [(k, v) for k, v in headers if k.lower() != "connection"]
                    fwd_headers.append(("Connection", "close"))
                    req_head = (
                        f"{method} {target} {version}\r\n"
                        + "".join(f"{k}: {v}\r\n" for k, v in fwd_headers)
                        + "\r\n"
                    ).encode("iso-8859-1")
                    tls_up.sendall(req_head + rest)
                    while True:
                        data = tls_up.recv(16384)
                        if not data:
                            break
                        tls_client.sendall(data)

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
