"""Tiện ích bảo mật (F5): Argon2id/scrypt, cookie session 12h, CSRF, AES-GCM, HMAC policy, RBAC."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import struct
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta
from typing import Any
from urllib.parse import quote

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import or_, select, update
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import get_db
from app.models import Child, Device, DeviceToken, User, WebSession, utcnow

# ---------------------------------------------------------------------------
# Mật khẩu: Argon2id (argon2-cffi), tham số theo khuyến nghị OWASP
# ---------------------------------------------------------------------------
_PH = PasswordHasher(time_cost=3, memory_cost=64 * 1024, parallelism=2)  # Argon2id mặc định


class PasswordPolicyError(ValueError):
    pass


def validate_password_policy(password: str) -> None:
    min_len = get_settings().password_min_length
    if len(password) < min_len:
        raise PasswordPolicyError(f"Mật khẩu phải có tối thiểu {min_len} ký tự.")


def hash_password(password: str) -> str:
    validate_password_policy(password)
    return _PH.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return _PH.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


# Hash giả để so sánh khi username không tồn tại (chống dò tài khoản theo thời gian phản hồi)
_DUMMY_HASH = _PH.hash(secrets.token_urlsafe(16))


def tokens_equal(a: str, b: str) -> bool:
    """So sánh hằng thời gian; so trên bytes vì compare_digest(str) lỗi với ký tự ngoài ASCII."""
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def dummy_verify() -> None:
    verify_password(_DUMMY_HASH, "not-the-password")


# ---------------------------------------------------------------------------
# Token & băm bí mật
# ---------------------------------------------------------------------------
def new_token(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def hash_device_secret(value: str) -> str:
    """Băm bí mật thiết bị (fingerprint, mã ghép) bằng HMAC-SHA256 với pepper từ env."""
    pepper = get_settings().device_secret_pepper.encode("utf-8")
    return hmac.new(pepper, value.encode("utf-8"), hashlib.sha256).hexdigest()


ENROLL_CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # bỏ 0/O/1/I dễ nhầm


def new_enroll_code(length: int = 8) -> str:
    return "".join(secrets.choice(ENROLL_CODE_ALPHABET) for _ in range(length))


# ---------------------------------------------------------------------------
# AES-256-GCM cho trường nhạy cảm (khóa từ env OGK_AES_KEY, không hardcode)
# ---------------------------------------------------------------------------
_AES_PREFIX = "gcm1:"


def encrypt_field(plaintext: str | None, aad: str = "ogk") -> str | None:
    if plaintext is None:
        return None
    nonce = os.urandom(12)
    ct = AESGCM(get_settings().aes_key).encrypt(nonce, plaintext.encode("utf-8"), aad.encode())
    return _AES_PREFIX + base64.urlsafe_b64encode(nonce + ct).decode("ascii")


def decrypt_field(token: str | None, aad: str = "ogk") -> str | None:
    if token is None:
        return None
    if not token.startswith(_AES_PREFIX):
        raise ValueError("Trường dữ liệu không ở định dạng AES-GCM hợp lệ.")
    b64 = token[len(_AES_PREFIX):].strip()
    padded = b64 + "=" * (-len(b64) % 4)
    raw = base64.b64decode(padded.replace("-", "+").replace("_", "/"), validate=True)
    if len(raw) < 28:
        raise ValueError("Dữ liệu AES-GCM quá ngắn.")
    nonce, ct = raw[:12], raw[12:]
    return AESGCM(get_settings().aes_key).decrypt(nonce, ct, aad.encode()).decode("utf-8")


# ---------------------------------------------------------------------------
# HMAC-SHA256 ký chính sách (phải khớp agent/src/policy_enforcer.py)
# ---------------------------------------------------------------------------
def canonical_policy_bytes(policy: dict[str, Any]) -> bytes:
    payload = {k: v for k, v in policy.items() if k != "signature_hmac"}
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def sign_policy(policy: dict[str, Any], secret: str | None = None) -> str:
    raw_secret = get_settings().policy_hmac_secret if secret is None else secret
    key = raw_secret.encode("utf-8")
    return hmac.new(key, canonical_policy_bytes(policy), hashlib.sha256).hexdigest()


def verify_policy_signature(policy: dict[str, Any], secret: str | None = None) -> bool:
    sig = policy.get("signature_hmac")
    if not isinstance(sig, str) or not sig:
        return False
    return tokens_equal(sig.lower(), sign_policy(policy, secret))


# ---------------------------------------------------------------------------
# Giới hạn tần suất theo IP (cửa sổ trượt, trong bộ nhớ — tự dọn key hết hạn)
# ---------------------------------------------------------------------------
class RateLimiter:
    def __init__(self, max_keys: int = 10_000) -> None:
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()
        self._max_keys = max_keys
        self._ops = 0

    def _prune_locked(self, now: float, window_sec: float) -> None:
        stale = [k for k, q in self._hits.items() if not q or (now - q[-1]) > window_sec]
        for k in stale:
            self._hits.pop(k, None)
        if len(self._hits) > self._max_keys:
            # Cắt bớt các bucket cũ nhất nếu vượt ngưỡng bộ nhớ
            ordered = sorted(self._hits.items(), key=lambda kv: kv[1][-1] if kv[1] else 0.0)
            for k, _ in ordered[: len(self._hits) - self._max_keys]:
                self._hits.pop(k, None)

    def hit(self, key: str, limit: int, window_sec: float = 60.0) -> bool:
        """Ghi nhận 1 lượt; trả về False nếu vượt ``limit`` trong ``window_sec``."""
        now = time.monotonic()
        with self._lock:
            self._ops += 1
            if self._ops >= 256 or len(self._hits) > self._max_keys:
                self._ops = 0
                self._prune_locked(now, max(window_sec, 60.0))
            q = self._hits[key]
            while q and now - q[0] > window_sec:
                q.popleft()
            if len(q) >= limit:
                return False
            q.append(now)
            return True

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()
            self._ops = 0


rate_limiter = RateLimiter()


def client_ip(request: Request) -> str:
    # Không tin X-Forwarded-For (không có reverse proxy trong lab) để tránh giả mạo IP
    return request.client.host if request.client else "unknown"


def enforce_rate_limit(request: Request, bucket: str, limit: int) -> None:
    if not rate_limiter.hit(f"{bucket}:{client_ip(request)}", limit):
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Quá nhiều yêu cầu, thử lại sau.")


# ---------------------------------------------------------------------------
# Phiên web (cookie HttpOnly + Secure + SameSite=Lax, 12 giờ, thu hồi phía server)
# ---------------------------------------------------------------------------
PRE_CSRF_COOKIE = "ogk_csrf_pre"  # double-submit cookie cho form đăng nhập (chưa có phiên)


def create_web_session(db: Session, user: User, ip: str) -> tuple[str, WebSession]:
    settings = get_settings()
    raw = new_token()
    sess = WebSession(
        token_hash=sha256_hex(raw),
        user_id=user.id,
        csrf_token=new_token(24),
        ip=ip,
        expires_at=utcnow() + timedelta(seconds=settings.session_ttl_sec),
    )
    db.add(sess)
    db.commit()
    return raw, sess


def set_session_cookie(response, raw_token: str) -> None:
    settings = get_settings()
    response.set_cookie(
        settings.session_cookie_name,
        raw_token,
        max_age=settings.session_ttl_sec,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="lax",
        path="/",
    )


def clear_session_cookie(response) -> None:
    settings = get_settings()
    response.delete_cookie(
        settings.session_cookie_name, path="/", secure=settings.cookie_secure, httponly=True,
        samesite="lax",
    )


def load_web_session(db: Session, request: Request) -> WebSession | None:
    raw = request.cookies.get(get_settings().session_cookie_name)
    if not raw:
        return None
    sess = db.scalar(select(WebSession).where(WebSession.token_hash == sha256_hex(raw)))
    if sess is None or sess.revoked_at is not None or sess.expires_at <= utcnow():
        return None
    return sess


class AuthContext:
    def __init__(self, user: User, session: WebSession) -> None:
        self.user = user
        self.session = session

    @property
    def role(self) -> str:
        return self.user.role


def optional_auth(request: Request, db: Session = Depends(get_db)) -> AuthContext | None:
    sess = load_web_session(db, request)
    if sess is None:
        return None
    user = db.get(User, sess.user_id)
    if user is None:
        return None
    return AuthContext(user, sess)


def require_auth(ctx: AuthContext | None = Depends(optional_auth)) -> AuthContext:
    if ctx is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Chưa đăng nhập.")
    return ctx


def require_roles(*roles: str):
    allowed = set(roles)

    def _dep(ctx: AuthContext = Depends(require_auth)) -> AuthContext:
        if ctx.role not in allowed:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Không đủ quyền.")
        return ctx

    return _dep


async def _submitted_csrf(request: Request) -> str | None:
    header = request.headers.get("X-CSRF-Token")
    if header:
        return header
    ctype = request.headers.get("content-type", "")
    if "application/x-www-form-urlencoded" in ctype or "multipart/form-data" in ctype:
        form = await request.form()
        value = form.get("csrf_token")
        return str(value) if value is not None else None
    return None


async def require_csrf(request: Request, ctx: AuthContext = Depends(require_auth)) -> AuthContext:
    """Chống CSRF cho mọi thao tác ghi: token gắn với phiên server (synchronizer token)."""
    submitted = await _submitted_csrf(request)
    if not submitted or not tokens_equal(submitted, ctx.session.csrf_token):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "CSRF token không hợp lệ.")
    return ctx


# ---------------------------------------------------------------------------
# Chống IDOR: kiểm tra quyền sở hữu ở TẦNG TRUY VẤN
# ---------------------------------------------------------------------------
def owned_children_stmt(user: User):
    """Câu truy vấn chỉ trả về các trẻ mà ``user`` có quyền xem."""
    stmt = select(Child)
    if user.role == "admin":
        return stmt
    if user.role == "parent":
        return stmt.where(Child.parent_id == user.id)
    if user.role == "child-view":
        return stmt.where(Child.id == user.child_id)
    return stmt.where(Child.id.is_(None))


def get_owned_child(db: Session, user: User, child_id: str) -> Child:
    """Lấy trẻ theo id KÈM điều kiện sở hữu trong WHERE; không thấy → 404 (không lộ tồn tại)."""
    child = db.scalar(owned_children_stmt(user).where(Child.id == child_id))
    if child is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Không tìm thấy hồ sơ trẻ.")
    return child


def get_owned_device(db: Session, user: User, device_id: str) -> Device:
    stmt = select(Device).join(Child, Device.child_id == Child.id).where(Device.id == device_id)
    if user.role == "parent":
        stmt = stmt.where(Child.parent_id == user.id)
    elif user.role == "child-view":
        stmt = stmt.where(Child.id == user.child_id)
    elif user.role != "admin":
        stmt = stmt.where(Device.id.is_(None))
    device = db.scalar(stmt)
    if device is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Không tìm thấy thiết bị.")
    return device


def owned_child_ids(db: Session, user: User) -> list[str]:
    return [c.id for c in db.scalars(owned_children_stmt(user)).all()]


# ---------------------------------------------------------------------------
# Xác thực thiết bị (Bearer access token 15 phút, gắn với device_id)
# ---------------------------------------------------------------------------
def issue_device_tokens(db: Session, device: Device) -> dict[str, Any]:
    settings = get_settings()
    access, refresh = new_token(), new_token(48)
    now = utcnow()
    db.add_all(
        [
            DeviceToken(
                device_id=device.id,
                kind="access",
                token_hash=sha256_hex(access),
                expires_at=now + timedelta(seconds=settings.access_token_ttl_sec),
            ),
            DeviceToken(
                device_id=device.id,
                kind="refresh",
                token_hash=sha256_hex(refresh),
                expires_at=now + timedelta(seconds=settings.refresh_token_ttl_sec),
            ),
        ]
    )
    return {
        "access_token": access,
        "refresh_token": refresh,
        "token_type": "bearer",
        "expires_in": settings.access_token_ttl_sec,
    }


def device_and_token_from_raw(
    db: Session, raw_token: str | None, kind: str = "access"
) -> tuple[Device, DeviceToken] | None:
    if not raw_token:
        return None
    tok = db.scalar(
        select(DeviceToken).where(
            DeviceToken.token_hash == sha256_hex(raw_token), DeviceToken.kind == kind
        )
    )
    if tok is None or tok.revoked_at is not None or tok.expires_at <= utcnow():
        return None
    device = db.get(Device, tok.device_id)
    if device is None or device.revoked_at is not None:
        return None
    return device, tok


def device_from_token(db: Session, raw_token: str | None, kind: str = "access") -> Device | None:
    pair = device_and_token_from_raw(db, raw_token, kind=kind)
    return pair[0] if pair is not None else None


def bearer_token(request_headers: Any) -> str | None:
    auth = request_headers.get("authorization") or request_headers.get("Authorization")
    if not auth or not auth.lower().startswith("bearer "):
        return None
    return auth.split(" ", 1)[1].strip()


def require_device(request: Request, db: Session = Depends(get_db)) -> Device:
    device = device_from_token(db, bearer_token(request.headers))
    if device is None:
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            "Token thiết bị không hợp lệ, hết hạn hoặc thiết bị đã bị thu hồi.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return device


def revoke_device_tokens(db: Session, device_id: str) -> int:
    now = utcnow()
    count = 0
    for tok in db.scalars(
        select(DeviceToken).where(DeviceToken.device_id == device_id, DeviceToken.revoked_at.is_(None))
    ):
        tok.revoked_at = now
        count += 1
    return count


def iso(dt: datetime | None) -> str | None:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ") if dt else None


# ---------------------------------------------------------------------------
# Xác thực 2 yếu tố TOTP (RFC 6238 — thuần stdlib, không cần cài thêm thư viện)
# ---------------------------------------------------------------------------
def generate_totp_secret(nbytes: int = 20) -> str:
    """Sinh bí mật TOTP Base32 không padding (160-bit theo khuyến nghị RFC 6238)."""
    return base64.b32encode(secrets.token_bytes(nbytes)).decode("ascii").rstrip("=")


def totp_code(
    secret_b32: str,
    for_time: float | None = None,
    step: int = 30,
    digits: int = 6,
) -> str:
    """Tính mã TOTP 6 chữ số (HMAC-SHA1, chu kỳ 30 giây)."""
    norm = secret_b32.strip().replace(" ", "").upper()
    padded = norm + "=" * (-len(norm) % 8)
    key = base64.b32decode(padded, casefold=True)
    ts = time.time() if for_time is None else float(for_time)
    counter = int(ts // step)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % (10**digits)
    return str(code_int).zfill(digits)


def match_totp_step(
    secret_b32: str,
    code: str,
    window: int = 1,
    for_time: float | None = None,
    step: int = 30,
) -> int | None:
    """Trả về số chu kỳ (time step) mà mã TOTP khớp, hoặc None nếu sai (chấp nhận ±window chu kỳ 30s)."""
    cleaned = str(code or "").strip().replace(" ", "")
    if not cleaned.isascii() or not cleaned.isdigit() or len(cleaned) != 6:
        return None
    ts = time.time() if for_time is None else float(for_time)
    base_step = int(ts // step)
    for delta in range(-window, window + 1):
        expected = totp_code(secret_b32, for_time=ts + delta * step, step=step)
        if tokens_equal(cleaned, expected):
            return base_step + delta
    return None


def verify_totp_code_step(
    secret_b32: str,
    code: str,
    window: int = 1,
    for_time: float | None = None,
    step: int = 30,
) -> int | None:
    """Alias tương thích của match_totp_step."""
    return match_totp_step(secret_b32, code, window=window, for_time=for_time, step=step)


def verify_totp_code(
    secret_b32: str,
    code: str,
    window: int = 1,
    for_time: float | None = None,
    step: int = 30,
) -> bool:
    """Xác minh mã TOTP (KHÔNG chống dùng lại — khi đăng nhập/tắt 2FA hãy dùng consume_totp)."""
    return match_totp_step(secret_b32, code, window=window, for_time=for_time, step=step) is not None


def consume_totp(user: User, code: str, *, db: Session | None = None) -> bool:
    """Xác minh mã TOTP của ``user`` và đánh dấu đã dùng nguyên tử (mỗi chu kỳ 30s chỉ dùng được 1 lần)."""
    if not user.totp_secret_enc:
        return False
    try:
        secret_b32 = decrypt_field(user.totp_secret_enc, aad="user.totp") or ""
    except Exception:
        return False
    matched = match_totp_step(secret_b32, code) if secret_b32 else None
    if matched is None:
        return False
    if db is not None:
        # Chống TOCTOU race condition: cập nhật nguyên tử có điều kiện tại tầng CSDL
        res = db.execute(
            update(User)
            .where(
                User.id == user.id,
                or_(User.totp_last_step.is_(None), User.totp_last_step < matched),
            )
            .values(totp_last_step=matched)
        )
        if (res.rowcount or 0) != 1:
            return False
        user.totp_last_step = matched
        return True
    if user.totp_last_step is not None and matched <= user.totp_last_step:
        return False
    user.totp_last_step = matched
    return True


def build_otpauth_uri(secret_b32: str, username: str, issuer: str = "OGK") -> str:
    label = quote(f"{issuer}:{username}")
    return f"otpauth://totp/{label}?secret={secret_b32}&issuer={quote(issuer)}&algorithm=SHA1&digits=6&period=30"
