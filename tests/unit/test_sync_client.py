"""Unit tests cho agent.src.sync_client."""

import hashlib
from pathlib import Path
import sys

import httpx

AGENT_DIR = Path(__file__).resolve().parents[2] / "agent"
if str(AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(AGENT_DIR))

from src.local_store import LocalStore  # noqa: E402
from src.policy_enforcer import PolicyEnforcer, compute_policy_hmac  # noqa: E402
from src.sync_client import SyncClient, verify_cert_sha256_pin  # noqa: E402

SECRET = "test-secret"


def test_verify_cert_sha256_pin() -> None:
    fake_der = b"fake-x509-der-certificate-bytes"
    expected_hex = hashlib.sha256(fake_der).hexdigest()
    assert verify_cert_sha256_pin(fake_der, expected_hex) is True
    assert verify_cert_sha256_pin(fake_der, "0" * 64) is False


def test_enroll_heartbeat_policy_sync_and_flush_events(tmp_path: Path) -> None:
    signed_policy = {
        "policy_id": "pol_01",
        "policy_version": 2,
        "child_id": "child_01",
        "daily_quota_weekday_min": 90,
        "offline_grace_days": 3,
        "offline_fallback": "fail-open",
    }
    signed_policy["signature_hmac"] = compute_policy_hmac(signed_policy, SECRET)
    received_batches: list[list[dict]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/enroll":
            return httpx.Response(
                200,
                json={
                    "device_id": "dev_01",
                    "child_id": "child_01",
                    "access_token": "tok_access",
                    "refresh_token": "tok_refresh",
                },
            )
        if request.url.path == "/heartbeat":
            return httpx.Response(
                200,
                json={
                    "latest_policy_version": 2,
                    "server_utc_ts": 1765340000.0,
                    "pending_commands": [],
                },
            )
        if request.url.path == "/policy":
            return httpx.Response(200, json=signed_policy)
        if request.url.path == "/events":
            import json

            body = json.loads(request.content.decode("utf-8"))
            received_batches.append(body["events"])
            return httpx.Response(202, json={"accepted": len(body["events"])})
        return httpx.Response(404)

    store = LocalStore(tmp_path / "sync.db")
    enforcer = PolicyEnforcer(store, SECRET)
    mock_http = httpx.Client(base_url="https://localhost:8443", transport=httpx.MockTransport(handler))
    client = SyncClient("https://localhost:8443", store, enforcer, http_client=mock_http)

    # 1. Enroll
    res = client.enroll("ABCD1234", "fp-win11-01")
    assert res["device_id"] == "dev_01"
    assert store.get_state("access_token") == "tok_access"

    # 2. Heartbeat phát hiện version 2 > 0 -> tự gọi GET /policy và lưu cache
    hb = client.heartbeat(used_seconds_today=120, is_locked=False)
    assert hb["latest_policy_version"] == 2
    assert store.get_policy_version() == 2

    # 3. Enqueue event offline rồi flush lên server
    store.enqueue_event({
        "idempotency_key": "ev-001",
        "device_id": "dev_01",
        "child_id": "child_01",
        "type": "blocked_domain",
        "subject": "example-game.com",
        "duration_sec": 0,
        "policy_id": "pol_01",
    })
    sent_count = client.flush_events()
    assert sent_count == 1
    assert len(received_batches) == 1
    assert store.get_pending_events() == []

    mock_http.close()
    store.close()


def test_token_refresh_on_401_and_device_requests(tmp_path: Path) -> None:
    signed_policy = {
        "policy_id": "pol_01",
        "policy_version": 1,
        "child_id": "child_01",
    }
    signed_policy["signature_hmac"] = compute_policy_hmac(signed_policy, SECRET)

    def handler(request: httpx.Request) -> httpx.Response:
        auth = request.headers.get("Authorization", "")
        if request.url.path == "/enroll/refresh":
            return httpx.Response(
                200,
                json={"access_token": "tok_new", "refresh_token": "ref_new"},
            )
        if auth != "Bearer tok_new":
            return httpx.Response(401, json={"detail": "expired"})
        if request.url.path == "/policy":
            return httpx.Response(200, json=signed_policy)
        if request.url.path == "/device/requests" and request.method == "POST":
            return httpx.Response(201, json={"id": "r1", "status": "pending"})
        if request.url.path == "/device/requests" and request.method == "GET":
            return httpx.Response(200, json={"requests": [{"id": "r1", "status": "approved"}]})
        return httpx.Response(404)

    store = LocalStore(tmp_path / "refresh.db")
    store.set_state("access_token", "tok_old")
    store.set_state("refresh_token", "ref_old")
    enforcer = PolicyEnforcer(store, SECRET)
    mock_http = httpx.Client(base_url="https://localhost:8443", transport=httpx.MockTransport(handler))
    client = SyncClient("https://localhost:8443", store, enforcer, http_client=mock_http)

    assert client.fetch_policy() is True
    assert store.get_state("access_token") == "tok_new"
    assert store.get_state("refresh_token") == "ref_new"

    created = client.submit_device_request("extra_time", "Lam bai", requested_minutes=15)
    assert created["id"] == "r1"
    listed = client.list_device_requests()
    assert listed[0]["status"] == "approved"

    mock_http.close()
    store.close()


def test_real_tls_certificate_pinning_over_https(tmp_path: Path) -> None:
    from datetime import datetime, timedelta, timezone
    import http.server
    import ipaddress
    import ssl
    import threading

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    import pytest

    now = datetime.now(timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "OGK-Test-CA")])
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
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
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
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(srv_key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )

    ca_path = tmp_path / "ca.crt"
    srv_crt_path = tmp_path / "server.crt"
    srv_key_path = tmp_path / "server.key"
    ca_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    srv_crt_path.write_bytes(srv_cert.public_bytes(serialization.Encoding.PEM))
    srv_key_path.write_bytes(
        srv_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    pin_hex = srv_cert.fingerprint(hashes.SHA256()).hex()

    class _Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            body = b'{"requests":[]}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    srv_ssl = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_ssl.load_cert_chain(str(srv_crt_path), str(srv_key_path))
    server.socket = srv_ssl.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    port = server.server_address[1]
    store = LocalStore(tmp_path / "tls.db")
    store.set_state("access_token", "tok")
    enforcer = PolicyEnforcer(store, SECRET)

    ok_client = SyncClient(
        f"https://127.0.0.1:{port}",
        store,
        enforcer,
        ca_cert_path=ca_path,
        pinned_server_sha256=pin_hex,
    )
    bad_client = SyncClient(
        f"https://127.0.0.1:{port}",
        store,
        enforcer,
        ca_cert_path=ca_path,
        pinned_server_sha256="0" * 64,
    )
    try:
        assert ok_client.list_device_requests() == []
        with pytest.raises(ssl.SSLCertVerificationError):
            bad_client.list_device_requests()
    finally:
        ok_client.close()
        bad_client.close()
        server.shutdown()
        server.server_close()
        store.close()
