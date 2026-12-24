"""Chạy OGK-Server qua HTTPS (TLS 1.2+) bằng chứng chỉ lab do agent/scripts/gen_lab_certs.py sinh.

    cd server
    python run_server.py                    # https://0.0.0.0:8443
    python run_server.py --port 9443 --cert ..\\agent\\certs\\server.crt --key ..\\agent\\certs\\server.key
"""

from __future__ import annotations

import argparse
import ssl
from pathlib import Path

import uvicorn

SERVER_DIR = Path(__file__).resolve().parent
DEFAULT_CERT_DIR = SERVER_DIR.parent / "agent" / "certs"


def main() -> None:
    ap = argparse.ArgumentParser(description="OGK-Server (TLS 1.2+)")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8443)
    ap.add_argument("--cert", default=str(DEFAULT_CERT_DIR / "server.crt"))
    ap.add_argument("--key", default=str(DEFAULT_CERT_DIR / "server.key"))
    ap.add_argument("--insecure-http", action="store_true",
                    help="Chỉ dùng khi phát triển cục bộ (luôn bind 127.0.0.1; đặt OGK_COOKIE_SECURE=false nếu cần đăng nhập HTTP).")
    args = ap.parse_args()

    if args.insecure_http:
        import os
        if os.environ.get("OGK_COOKIE_SECURE", "true").strip().lower() not in ("0", "false", "no", "off"):
            print("CẢNH BÁO: OGK_COOKIE_SECURE=true trên HTTP thuần có thể làm trình duyệt không gửi cookie phiên.")
        uvicorn.run("app.main:app", host="127.0.0.1", port=args.port)
        return

    cert, key = Path(args.cert), Path(args.key)
    if not cert.is_file() or not key.is_file():
        raise SystemExit(
            f"Không tìm thấy chứng chỉ {cert} / {key}. Chạy: python ..\\agent\\scripts\\gen_lab_certs.py"
        )
    # Python 3.10+ mặc định tối thiểu TLS 1.2 cho PROTOCOL_TLS_SERVER; ghi rõ để kiểm chứng
    uvicorn.run(
        "app.main:app",
        host=args.host,
        port=args.port,
        ssl_certfile=str(cert),
        ssl_keyfile=str(key),
        ssl_version=ssl.PROTOCOL_TLS_SERVER,
        ssl_ciphers="ECDHE+AESGCM:ECDHE+CHACHA20:!aNULL:!MD5:!RC4",
    )


if __name__ == "__main__":
    main()
