"""Router xác thực (/auth): đăng nhập, đăng xuất, khóa tạm 15 phút sau 5 lần sai."""

from __future__ import annotations

import re
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse, RedirectResponse
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import get_db
from app.models import User, WebSession, utcnow
from app.security import (
    PRE_CSRF_COOKIE,
    AuthContext,
    PasswordPolicyError,
    build_otpauth_uri,
    clear_session_cookie,
    client_ip,
    consume_totp,
    create_web_session,
    decrypt_field,
    dummy_verify,
    encrypt_field,
    enforce_rate_limit,
    generate_totp_secret,
    hash_password,
    iso,
    match_totp_step,
    new_token,
    require_auth,
    require_csrf,
    require_roles,
    set_session_cookie,
    tokens_equal,
    validate_password_policy,
    verify_password,
)
from app.services import audit

router = APIRouter(prefix="/auth", tags=["auth"])

GENERIC_LOGIN_ERROR = "Tên đăng nhập hoặc mật khẩu không đúng."
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,64}$")


def set_pre_csrf_cookie(response: Response, token: str) -> None:
    """CSRF cho form đăng nhập (chưa có phiên): double-submit cookie."""
    response.set_cookie(
        PRE_CSRF_COOKIE, token, max_age=3600, httponly=True, secure=get_settings().cookie_secure,
        samesite="lax", path="/",
    )


def issue_pre_csrf(response: Response) -> str:
    token = new_token(24)
    set_pre_csrf_cookie(response, token)
    return token


@router.get("/csrf")
def get_login_csrf(response: Response) -> dict[str, str]:
    """Lấy CSRF token cho form/JSON đăng nhập."""
    return {"csrf_token": issue_pre_csrf(response)}


async def _read_credentials(request: Request) -> tuple[str, str, str | None, str, bool]:
    ctype = request.headers.get("content-type", "")
    if "application/json" in ctype:
        try:
            data = await request.json()
        except ValueError:
            data = None
        if not isinstance(data, dict):
            data = {}  # body hỏng → coi như thiếu thông tin, trả lỗi chung thay vì 500
        return (
            "" if data.get("username") is None else str(data.get("username", "")),
            "" if data.get("password") is None else str(data.get("password", "")),
            request.headers.get("X-CSRF-Token") or data.get("csrf_token"),
            "" if data.get("totp_code") is None else str(data.get("totp_code", "")),
            True,
        )
    form = await request.form()
    return (
        str(form.get("username") or ""),
        str(form.get("password") or ""),
        request.headers.get("X-CSRF-Token") or form.get("csrf_token"),
        str(form.get("totp_code") or ""),
        False,
    )


def _fail(is_json: bool, message: str, code: int, redirect_path: str = "/login"):
    if is_json:
        return JSONResponse({"detail": message}, status_code=code)
    from urllib.parse import quote

    return RedirectResponse(f"{redirect_path}?error={quote(message)}", status_code=status.HTTP_303_SEE_OTHER)


async def _read_registration(request: Request) -> tuple[str, str, str | None, str | None, bool]:
    ctype = request.headers.get("content-type", "")
    if "application/json" in ctype:
        try:
            data = await request.json()
        except ValueError:
            data = None
        if not isinstance(data, dict):
            data = {}
        confirm_raw = data.get("confirm_password")
        return (
            "" if data.get("username") is None else str(data.get("username", "")),
            "" if data.get("password") is None else str(data.get("password", "")),
            None if confirm_raw is None else str(confirm_raw),
            request.headers.get("X-CSRF-Token") or data.get("csrf_token"),
            True,
        )
    form = await request.form()
    return (
        str(form.get("username") or ""),
        str(form.get("password") or ""),
        str(form.get("confirm_password") or ""),
        request.headers.get("X-CSRF-Token") or form.get("csrf_token"),
        False,
    )


@router.post("/register")
async def register(request: Request, db: Session = Depends(get_db)):
    """Đăng ký tài khoản phụ huynh mới (role luôn là 'parent', tự đăng nhập sau khi tạo)."""
    settings = get_settings()
    enforce_rate_limit(request, "register", settings.rate_limit_login_per_min)
    username_raw, password, confirm_password, submitted_csrf, is_json = await _read_registration(request)

    pre = request.cookies.get(PRE_CSRF_COOKIE)
    if not pre or not submitted_csrf or not tokens_equal(pre, str(submitted_csrf)):
        return _fail(is_json, "Phiên đăng ký hết hạn, vui lòng tải lại trang.", 403, "/register")

    username = username_raw.strip()
    if not USERNAME_RE.fullmatch(username):
        return _fail(
            is_json,
            "Tên đăng nhập phải dài 3–64 ký tự và chỉ gồm chữ cái, số, dấu chấm, gạch ngang hoặc gạch dưới.",
            400,
            "/register",
        )

    try:
        validate_password_policy(password)
    except PasswordPolicyError as exc:
        return _fail(is_json, str(exc), 400, "/register")

    if (not is_json or confirm_password is not None) and password != (confirm_password or ""):
        return _fail(is_json, "Mật khẩu xác nhận không khớp.", 400, "/register")

    existing = db.scalar(select(User).where(func.lower(User.username) == username.lower()))
    if existing is not None:
        return _fail(is_json, "Tên đăng nhập đã tồn tại, vui lòng chọn tên khác.", 409, "/register")

    pw_hash = await run_in_threadpool(hash_password, password)
    user = User(username=username, password_hash=pw_hash, role="parent")
    db.add(user)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        return _fail(is_json, "Tên đăng nhập đã tồn tại, vui lòng chọn tên khác.", 409, "/register")

    ip = client_ip(request)
    raw, _sess = create_web_session(db, user, ip)
    audit(
        db,
        request=request,
        actor=user,
        action="register",
        target_type="user",
        target_id=user.id,
        new_value={"role": "parent"},
    )
    db.commit()

    target = "/dashboard"
    if is_json:
        resp: Response = JSONResponse(
            {
                "ok": True,
                "user": user.username,
                "role": user.role,
                "csrf_token": _sess.csrf_token,
                "redirect": target,
            },
            status_code=status.HTTP_201_CREATED,
        )
    else:
        resp = RedirectResponse(target, status_code=status.HTTP_303_SEE_OTHER)
    set_session_cookie(resp, raw)
    resp.delete_cookie(
        PRE_CSRF_COOKIE,
        path="/",
        httponly=True,
        secure=settings.cookie_secure,
        samesite="lax",
    )
    return resp


@router.post("/login")
async def login(request: Request, db: Session = Depends(get_db)):
    settings = get_settings()
    enforce_rate_limit(request, "login", settings.rate_limit_login_per_min)
    username, password, submitted_csrf, totp_code_val, is_json = await _read_credentials(request)

    pre = request.cookies.get(PRE_CSRF_COOKIE)
    if not pre or not submitted_csrf or not tokens_equal(pre, str(submitted_csrf)):
        return _fail(is_json, "Phiên đăng nhập hết hạn, vui lòng tải lại trang.", 403)

    user = db.scalar(select(User).where(User.username == username.strip()))
    now = utcnow()
    ip = client_ip(request)

    if user is None:
        # cân bằng thời gian phản hồi; Argon2 chạy trong threadpool để không chặn event loop
        await run_in_threadpool(dummy_verify)
        return _fail(is_json, GENERIC_LOGIN_ERROR, 401)

    password_ok = await run_in_threadpool(verify_password, user.password_hash, password)

    if user.locked_until and user.locked_until > now:
        # Chống dò tài khoản: chỉ người biết đúng mật khẩu mới thấy thông báo khóa;
        # sai mật khẩu → lỗi chung 401 giống hệt tài khoản không tồn tại.
        if not password_ok:
            return _fail(is_json, GENERIC_LOGIN_ERROR, 401)
        minutes = max(1, int((user.locked_until - now).total_seconds() // 60) + 1)
        return _fail(is_json, f"Tài khoản tạm khóa do nhập sai nhiều lần. Thử lại sau {minutes} phút.", 423)

    if not password_ok:
        user.failed_login_count += 1
        if user.failed_login_count >= settings.login_max_failures:
            user.locked_until = now + timedelta(seconds=settings.login_lockout_sec)
            user.failed_login_count = 0
            audit(db, request=request, actor=user, action="account_locked",
                  target_type="user", target_id=user.id, new_value={"locked_until": iso(user.locked_until)})
        db.commit()
        return _fail(is_json, GENERIC_LOGIN_ERROR, 401)

    if user.totp_enabled and user.totp_secret_enc:
        if not consume_totp(user, totp_code_val, db=db):
            user.failed_login_count += 1
            if user.failed_login_count >= settings.login_max_failures:
                user.locked_until = now + timedelta(seconds=settings.login_lockout_sec)
                user.failed_login_count = 0
                audit(db, request=request, actor=user, action="account_locked",
                      target_type="user", target_id=user.id, new_value={"locked_until": iso(user.locked_until)})
            db.commit()
            return _fail(is_json, "Mã xác thực 2 yếu tố (TOTP) không đúng, đã được dùng hoặc bị thiếu.", 401)

    user.failed_login_count = 0
    user.locked_until = None
    raw, _sess = create_web_session(db, user, ip)
    audit(db, request=request, actor=user, action="login", target_type="user", target_id=user.id)
    db.commit()

    target = "/child-view" if user.role == "child-view" else "/dashboard"
    if is_json:
        resp: Response = JSONResponse(
            {"ok": True, "user": user.username, "role": user.role, "csrf_token": _sess.csrf_token,
             "redirect": target}
        )
    else:
        resp = RedirectResponse(target, status_code=status.HTTP_303_SEE_OTHER)
    set_session_cookie(resp, raw)
    resp.delete_cookie(
        PRE_CSRF_COOKIE,
        path="/",
        httponly=True,
        secure=settings.cookie_secure,
        samesite="lax",
    )
    return resp


@router.post("/logout")
async def logout(
    request: Request,
    ctx: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
):
    sess = db.get(WebSession, ctx.session.id)
    if sess is not None:
        sess.revoked_at = utcnow()  # hủy phiên phía server
    audit(db, request=request, actor=ctx.user, action="logout", target_type="user", target_id=ctx.user.id)
    db.commit()
    if "application/json" in request.headers.get("accept", ""):
        resp: Response = JSONResponse({"ok": True})
    else:
        resp = RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
    clear_session_cookie(resp)
    return resp


@router.get("/me")
def me(ctx: AuthContext = Depends(require_auth)) -> dict:
    return {
        "user_id": ctx.user.id,
        "username": ctx.user.username,
        "role": ctx.user.role,
        "child_id": ctx.user.child_id,
        "totp_enabled": bool(ctx.user.totp_enabled),
        "csrf_token": ctx.session.csrf_token,
        "session_expires_at": iso(ctx.session.expires_at),
    }


class TotpCodeIn(BaseModel):
    totp_code: str = Field(min_length=6, max_length=8)


class TotpDisableIn(BaseModel):
    password: str = Field(min_length=1, max_length=256)
    totp_code: str = Field(min_length=6, max_length=8)


def setup_user_totp(db: Session, user: User, request: Request) -> dict[str, str]:
    if user.totp_enabled:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "2FA đang được bật. Hãy tắt 2FA bằng mật khẩu và mã TOTP hiện tại trước khi tạo khóa mới.",
        )
    enforce_rate_limit(request, f"totp_setup:{user.id}", 10)
    secret_b32 = generate_totp_secret()
    # Lưu vào cột chờ kích hoạt (pending), không chạm vào totp_secret_enc đang dùng
    user.totp_pending_secret_enc = encrypt_field(secret_b32, aad="user.totp")
    audit(db, request=request, actor=user, action="totp_setup_started", target_type="user", target_id=user.id)
    db.commit()
    return {
        "secret": secret_b32,
        "otpauth_uri": build_otpauth_uri(secret_b32, user.username),
    }


def enable_user_totp(db: Session, user: User, code: str, request: Request) -> None:
    enforce_rate_limit(request, f"totp_verify:{user.id}", 10)
    pending_enc = user.totp_pending_secret_enc or (user.totp_secret_enc if not user.totp_enabled else None)
    if not pending_enc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Chưa khởi tạo khóa TOTP.")
    try:
        secret_b32 = decrypt_field(pending_enc, aad="user.totp") or ""
    except Exception as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Khóa TOTP không giải mã được, hãy tạo khóa mới.") from exc
    matched = match_totp_step(secret_b32, code) if secret_b32 else None
    if matched is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Mã TOTP không hợp lệ.")
    user.totp_secret_enc = pending_enc
    user.totp_pending_secret_enc = None
    user.totp_enabled = True
    # Đánh dấu ngay chu kỳ 30s vừa kích hoạt đã sử dụng (RFC 6238 §5.2 chống phát lại mã kích hoạt)
    user.totp_last_step = matched
    audit(db, request=request, actor=user, action="totp_enabled", target_type="user", target_id=user.id)
    db.commit()


def disable_user_totp(
    db: Session,
    user: User,
    password: str,
    code: str,
    request: Request,
    *,
    password_verified: bool | None = None,
) -> None:
    settings = get_settings()
    enforce_rate_limit(request, f"totp_verify:{user.id}", 10)
    now = utcnow()
    if user.locked_until and user.locked_until > now:
        minutes = max(1, int((user.locked_until - now).total_seconds() // 60) + 1)
        raise HTTPException(
            status.HTTP_423_LOCKED,
            f"Tài khoản tạm khóa do nhập sai nhiều lần. Thử lại sau {minutes} phút.",
        )
    ok_pw = verify_password(user.password_hash, password) if password_verified is None else password_verified
    if not ok_pw:
        user.failed_login_count += 1
        if user.failed_login_count >= settings.login_max_failures:
            user.locked_until = now + timedelta(seconds=settings.login_lockout_sec)
            user.failed_login_count = 0
            audit(
                db,
                request=request,
                actor=user,
                action="account_locked",
                target_type="user",
                target_id=user.id,
                new_value={"locked_until": iso(user.locked_until)},
            )
        db.commit()
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Mật khẩu không đúng.")
    if user.totp_enabled and user.totp_secret_enc:
        try:
            decrypt_field(user.totp_secret_enc, aad="user.totp")
        except Exception as exc:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "Không giải mã được khóa TOTP hiện tại.") from exc
        if not consume_totp(user, code, db=db):
            user.failed_login_count += 1
            if user.failed_login_count >= settings.login_max_failures:
                user.locked_until = now + timedelta(seconds=settings.login_lockout_sec)
                user.failed_login_count = 0
                audit(
                    db,
                    request=request,
                    actor=user,
                    action="account_locked",
                    target_type="user",
                    target_id=user.id,
                    new_value={"locked_until": iso(user.locked_until)},
                )
            db.commit()
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Mã TOTP không đúng hoặc đã được dùng.")
    user.failed_login_count = 0
    user.locked_until = None
    user.totp_enabled = False
    user.totp_secret_enc = None
    user.totp_pending_secret_enc = None
    user.totp_last_step = None
    audit(db, request=request, actor=user, action="totp_disabled", target_type="user", target_id=user.id)
    db.commit()


@router.get("/totp/status")
def totp_status(ctx: AuthContext = Depends(require_auth)) -> dict[str, bool]:
    return {"enabled": bool(ctx.user.totp_enabled)}


@router.post("/totp/setup")
def totp_setup(
    request: Request,
    ctx: AuthContext = Depends(require_roles("parent", "admin")),
    _csrf: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    user = db.get(User, ctx.user.id)
    assert user is not None
    return setup_user_totp(db, user, request)


@router.post("/totp/enable")
def totp_enable(
    body: TotpCodeIn,
    request: Request,
    ctx: AuthContext = Depends(require_roles("parent", "admin")),
    _csrf: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> dict[str, bool]:
    user = db.get(User, ctx.user.id)
    assert user is not None
    enable_user_totp(db, user, body.totp_code, request)
    return {"ok": True, "enabled": True}


@router.post("/totp/disable")
async def totp_disable(
    body: TotpDisableIn,
    request: Request,
    ctx: AuthContext = Depends(require_roles("parent", "admin")),
    _csrf: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> dict[str, bool]:
    user = db.get(User, ctx.user.id)
    assert user is not None
    pw_ok = await run_in_threadpool(verify_password, user.password_hash, body.password)
    disable_user_totp(db, user, body.password, body.totp_code, request, password_verified=pw_ok)
    return {"ok": True, "enabled": False}
