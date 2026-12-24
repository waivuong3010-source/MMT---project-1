"""Sinh Root CA tự ký và Server Certificate cho môi trường lab OGK.

Ví dụ:
    python scripts/gen_lab_certs.py                         # localhost + 127.0.0.1
    python scripts/gen_lab_certs.py --ip 192.168.1.10       # thêm IP LAN cho mô hình Server <-> VM
    python scripts/gen_lab_certs.py --ip 192.168.56.1 --dns ogk-server.lab
"""
import argparse
from datetime import datetime, timedelta, timezone
import ipaddress
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def generate_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def save_key(key: rsa.RSAPrivateKey, path: Path) -> None:
    path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )


def save_cert(cert: x509.Certificate, path: Path) -> None:
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Sinh Root CA và Server Certificate cho môi trường lab OGK.")
    parser.add_argument(
        "--ip",
        action="append",
        default=[],
        help="Thêm địa chỉ IPv4/IPv6 vào SAN của server.crt (có thể truyền nhiều lần).",
    )
    parser.add_argument(
        "--dns",
        action="append",
        default=[],
        help="Thêm tên miền/hostname vào SAN của server.crt (có thể truyền nhiều lần).",
    )
    return parser.parse_args()


def main() -> None:
    args = _parse_args()
    out_dir = Path(__file__).resolve().parent.parent / "certs"
    out_dir.mkdir(parents=True, exist_ok=True)

    now = datetime.now(timezone.utc)

    # 1. Tạo Root CA
    ca_key = generate_key()
    ca_name = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "VN"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "OGK Lab CA"),
        x509.NameAttribute(NameOID.COMMON_NAME, "OGK-Root-CA"),
    ])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=365))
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
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )

    # 2. Tạo Server Certificate (ký bởi Root CA)
    server_key = generate_key()
    server_name = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "VN"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "OGK Server"),
        x509.NameAttribute(NameOID.COMMON_NAME, "localhost"),
    ])
    dns_names: list[str] = ["localhost"]
    for raw_dns in args.dns:
        name = raw_dns.strip()
        if name and name not in dns_names:
            dns_names.append(name)

    ip_addrs: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = [ipaddress.IPv4Address("127.0.0.1")]
    for raw_ip in args.ip:
        addr = ipaddress.ip_address(raw_ip.strip())
        if addr not in ip_addrs:
            ip_addrs.append(addr)

    san = x509.SubjectAlternativeName(
        [x509.DNSName(name) for name in dns_names] + [x509.IPAddress(addr) for addr in ip_addrs]
    )
    server_cert = (
        x509.CertificateBuilder()
        .subject_name(server_name)
        .issuer_name(ca_name)
        .public_key(server_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(san, critical=False)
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
            x509.SubjectKeyIdentifier.from_public_key(server_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )

    save_key(ca_key, out_dir / "ca.key")
    save_cert(ca_cert, out_dir / "ca.crt")
    save_key(server_key, out_dir / "server.key")
    save_cert(server_cert, out_dir / "server.crt")

    server_fp = server_cert.fingerprint(hashes.SHA256()).hex()
    print(f"Đã tạo chứng chỉ tại: {out_dir}")
    print(f"SAN DNS                   : {', '.join(dns_names)}")
    print(f"SAN IP                    : {', '.join(str(a) for a in ip_addrs)}")
    print(f"CA SHA-256 Fingerprint    : {ca_cert.fingerprint(hashes.SHA256()).hex()}")
    print(f"Server SHA-256 Fingerprint: {server_fp}")
    print(
        "LƯU Ý BẢO MẬT: Chỉ triển khai ca.crt (và server.crt nếu cần pin) sang máy trẻ — "
        "KHÔNG sao chép ca.key và server.key sang máy trẻ!"
    )
    print(
        "LƯU Ý ĐỒNG BỘ: Nếu Agent đã ghép đôi trước đó, hãy cập nhật OGK_SERVER_SHA256 hoặc chạy lại --enroll "
        "để đồng bộ pin SHA-256 mới."
    )


if __name__ == "__main__":
    main()
