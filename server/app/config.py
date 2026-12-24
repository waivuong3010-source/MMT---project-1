"""Cấu hình ứng dụng đọc từ biến môi trường (không hardcode khóa bí mật).

Mọi khóa bí mật (HMAC ký chính sách, khóa AES-GCM, pepper băm bí mật thiết bị)
được đọc từ biến môi trường hoặc tệp ``server/.env`` (đã nằm trong .gitignore).
Xem ``server/.env.example`` để biết danh sách biến.

Chế độ ``OGK_ENV=dev`` (mặc định) cho phép tự sinh khóa ngẫu nhiên *tạm thời*
khi thiếu biến môi trường để chạy thử nhanh; chế độ ``production`` bắt buộc
khai báo đủ khóa, nếu thiếu server từ chối khởi động.
"""

from __future__ import annotations

import base64
import logging
import os
import secrets
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

logger = logging.getLogger("ogk.config")

SERVER_DIR = Path(__file__).resolve().parent.parent
REPO_DIR = SERVER_DIR.parent


def _load_dotenv(path: Path) -> None:
    """Đọc tệp .env đơn giản (KEY=VALUE), không ghi đè biến đã có trong môi trường."""
    if not path.is_file():
        return
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    return int(raw) if raw not in (None, "") else default


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw in (None, ""):
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


@dataclass(frozen=True)
class Settings:
    env: str
    database_url: str
    # Khóa bí mật (đọc từ env, không hardcode)
    policy_hmac_secret: str
    aes_key: bytes
    device_secret_pepper: str
    # Phiên làm việc web (F5)
    session_cookie_name: str = "ogk_session"
    session_ttl_sec: int = 12 * 3600
    cookie_secure: bool = True
    # Xác thực phụ huynh (F5)
    password_min_length: int = 10
    login_max_failures: int = 5
    login_lockout_sec: int = 15 * 60
    rate_limit_login_per_min: int = 20
    rate_limit_api_per_min: int = 600
    # Thiết bị & ghép đôi (4.3, F5)
    enroll_code_ttl_sec: int = 10 * 60
    access_token_ttl_sec: int = 15 * 60
    refresh_token_ttl_sec: int = 30 * 24 * 3600
    heartbeat_interval_sec: int = 60
    clock_skew_warn_sec: int = 120
    # Lưu trữ (F3)
    retention_days: int = 90
    audit_retention_days: int = 365
    purge_interval_sec: int = 6 * 3600
    # Múi giờ gia đình (phút lệch so với UTC, mặc định UTC+7) để tính "ngày" sử dụng
    tz_offset_min: int = 420
    # Danh sách nguồn gốc được phép cho WebSocket/CORS (không dùng "*")
    allowed_origins: tuple[str, ...] = field(default_factory=tuple)

    @property
    def is_production(self) -> bool:
        return self.env == "production"


# Khóa tự sinh ở chế độ dev được LƯU LẠI (thư mục server/data đã nằm trong .gitignore) để seed,
# server và các lần khởi động sau dùng chung khóa — nếu không, dữ liệu mã hóa AES-GCM, chữ ký
# chính sách và token thiết bị sẽ vô hiệu sau mỗi lần chạy.
DEV_SECRETS_FILE = SERVER_DIR / "data" / "dev_secrets.env"
_MIN_SECRET_LEN = 32


def _require_secret(name: str, env: str, generator) -> str:
    value = os.environ.get(name, "").strip()
    if value:
        if value.lower().startswith("thay"):
            raise RuntimeError(f"{name} vẫn là giá trị mẫu trong .env.example — hãy thay bằng khóa thật.")
        if env == "production" and len(value) < _MIN_SECRET_LEN:
            raise RuntimeError(f"{name} quá ngắn (tối thiểu {_MIN_SECRET_LEN} ký tự).")
        return value
    if env == "production":
        raise RuntimeError(f"Thiếu biến môi trường bắt buộc {name} (OGK_ENV=production).")
    _load_dotenv(DEV_SECRETS_FILE)
    value = os.environ.get(name, "").strip()
    if value:
        return value
    value = generator()
    try:
        DEV_SECRETS_FILE.parent.mkdir(parents=True, exist_ok=True)
        needs_nl = False
        if DEV_SECRETS_FILE.exists():
            existing = DEV_SECRETS_FILE.read_bytes()
            needs_nl = bool(existing) and not existing.endswith(b"\n")
        with DEV_SECRETS_FILE.open("a", encoding="utf-8") as fh:
            if needs_nl:
                fh.write("\n")
            fh.write(f"{name}={value}\n")
        where = str(DEV_SECRETS_FILE)
    except OSError:  # pragma: no cover - thư mục chỉ đọc
        where = "bộ nhớ (KHÔNG lưu được, khóa sẽ đổi sau khi khởi động lại)"
    logger.warning("Thiếu %s — đã sinh khóa ngẫu nhiên cho chế độ dev và lưu tại %s. "
                   "Không dùng cho môi trường thật.", name, where)
    os.environ[name] = value
    return value


def _decode_aes_key(raw: str) -> bytes:
    cleaned = raw.strip()
    try:
        padded = cleaned + "=" * (-len(cleaned) % 4)
        key = base64.b64decode(padded.replace("-", "+").replace("_", "/"), validate=True)
    except Exception as exc:  # pragma: no cover - lỗi cấu hình
        raise RuntimeError("OGK_AES_KEY phải là base64 hợp lệ của 32 byte.") from exc
    if len(key) != 32:
        raise RuntimeError("OGK_AES_KEY phải giải mã ra đúng 32 byte (AES-256-GCM).")
    return key


def load_settings() -> Settings:
    _load_dotenv(SERVER_DIR / ".env")
    env = os.environ.get("OGK_ENV", "dev").strip().lower()

    default_db = SERVER_DIR / "data" / "ogk.db"
    database_url = os.environ.get("OGK_DATABASE_URL", f"sqlite:///{default_db.as_posix()}")

    hmac_secret = _require_secret("OGK_HMAC_SECRET", env, lambda: secrets.token_hex(32))
    aes_raw = _require_secret(
        "OGK_AES_KEY", env, lambda: base64.urlsafe_b64encode(secrets.token_bytes(32)).decode()
    )
    pepper = _require_secret("OGK_DEVICE_PEPPER", env, lambda: secrets.token_hex(32))

    origins = tuple(
        o.strip() for o in os.environ.get("OGK_ALLOWED_ORIGINS", "").split(",") if o.strip()
    )

    return Settings(
        env=env,
        database_url=database_url,
        policy_hmac_secret=hmac_secret,
        aes_key=_decode_aes_key(aes_raw),
        device_secret_pepper=pepper,
        cookie_secure=_env_bool("OGK_COOKIE_SECURE", True),
        session_ttl_sec=_env_int("OGK_SESSION_TTL_SEC", 12 * 3600),
        login_max_failures=_env_int("OGK_LOGIN_MAX_FAILURES", 5),
        login_lockout_sec=_env_int("OGK_LOGIN_LOCKOUT_SEC", 15 * 60),
        rate_limit_login_per_min=_env_int("OGK_RATE_LIMIT_LOGIN_PER_MIN", 20),
        rate_limit_api_per_min=_env_int("OGK_RATE_LIMIT_API_PER_MIN", 600),
        enroll_code_ttl_sec=_env_int("OGK_ENROLL_CODE_TTL_SEC", 10 * 60),
        access_token_ttl_sec=_env_int("OGK_ACCESS_TOKEN_TTL_SEC", 15 * 60),
        refresh_token_ttl_sec=_env_int("OGK_REFRESH_TOKEN_TTL_SEC", 30 * 24 * 3600),
        retention_days=_env_int("OGK_RETENTION_DAYS", 90),
        audit_retention_days=_env_int("OGK_AUDIT_RETENTION_DAYS", 365),
        purge_interval_sec=_env_int("OGK_PURGE_INTERVAL_SEC", 6 * 3600),
        tz_offset_min=_env_int("OGK_TZ_OFFSET_MIN", 420),
        allowed_origins=origins,
    )


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return load_settings()


def reset_settings_cache() -> None:
    """Dùng trong kiểm thử khi thay đổi biến môi trường."""
    get_settings.cache_clear()
