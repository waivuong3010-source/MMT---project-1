"""Router xác thực (/auth): đăng nhập, đăng xuất, khóa tạm 15 phút sau 5 lần sai."""

from __future__ import annotations

from datetime import timedelta

from fastapi import APIRouter, Depends, Request, Response, status
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse, RedirectResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import get_db
from app.models import User, WebSession, utcnow
from app.security import (
    PRE_CSRF_COOKIE,
    AuthContext,
    clear_session_cookie,
    client_ip,
    create_web_session,
    dummy_verify,
    enforce_rate_limit,
    iso,
    new_token,
    require_auth,
    require_csrf,
    set_session_cookie,
    tokens_equal,
    verify_password,
)
from app.services import audit

router = APIRouter(prefix="/auth", tags=["auth"])

GENERIC_LOGIN_ERROR = "Tên đăng nhập hoặc mật khẩu không đúng."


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


async def _read_credentials(request: Request) -> tuple[str, str, str | None, bool]:
    ctype = request.headers.get("content-type", "")
    if "application/json" in ctype:
        try:
            data = await request.json()
        except ValueError:
            data = None
        if not isinstance(data, dict):
            data = {}  # body hỏng → coi như thiếu thông tin, trả lỗi chung thay vì 500
        return (
            str(data.get("username", "")),
            str(data.get("password", "")),
            request.headers.get("X-CSRF-Token") or data.get("csrf_token"),
            True,
        )
    form = await request.form()
    return (
        str(form.get("username", "")),
        str(form.get("password", "")),
        request.headers.get("X-CSRF-Token") or form.get("csrf_token"),
        False,
    )


def _fail(is_json: bool, message: str, code: int):
    if is_json:
        return JSONResponse({"detail": message}, status_code=code)
    from urllib.parse import quote

    return RedirectResponse(f"/login?error={quote(message)}", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/login")
async def login(request: Request, db: Session = Depends(get_db)):
    settings = get_settings()
    enforce_rate_limit(request, "login", settings.rate_limit_login_per_min)
    username, password, submitted_csrf, is_json = await _read_credentials(request)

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
    resp.delete_cookie(PRE_CSRF_COOKIE, path="/")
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
        "csrf_token": ctx.session.csrf_token,
        "session_expires_at": iso(ctx.session.expires_at),
    }
