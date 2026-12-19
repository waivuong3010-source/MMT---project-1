"""Entrypoint FastAPI cho OGK-Server.

- Khởi tạo ứng dụng FastAPI, mount dashboard templates & static files.
- Middleware: rate limit theo IP, security headers (CSRF kiểm tra ở dependency ``require_csrf``).
- Routers: auth, enroll, policy, events, commands (WebSocket), reports, audit, web (dashboard).
- Tác vụ định kỳ xóa dữ liệu sự kiện quá 90 ngày (F3).

Chạy (từ thư mục ``server``)::

    python run_server.py            # HTTPS/TLS 1.2+ với chứng chỉ lab của agent/certs
    uvicorn app.main:app --port 8000  # HTTP thuần chỉ để phát triển cục bộ
"""

from __future__ import annotations

import asyncio
import logging
import sys
from contextlib import asynccontextmanager, suppress

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from app.config import REPO_DIR, get_settings
from app.database import SessionLocal, init_db
from app.security import client_ip, rate_limiter
from app.services import purge_expired

if str(REPO_DIR) not in sys.path:  # để import package /dashboard của Thành viên 3
    sys.path.insert(0, str(REPO_DIR))

from dashboard.app_adapter import mount_dashboard  # noqa: E402

from app.routers import audit, auth, commands, enroll, events, policy, reports, rewards, web  # noqa: E402

logger = logging.getLogger("ogk.server")

# sha256 của handler inline `this.form.submit()` trong dashboard/templates/parent_dashboard.html
_SELECT_SUBMIT_HASH = "sha256-osjxnKEPL/pQJbFk1dKsF7PYFmTyMWGmVSiL9inhxJY="


async def _retention_loop(interval_sec: int) -> None:
    while True:
        try:
            db = SessionLocal()
            try:
                counts = purge_expired(db)
                if any(counts.values()):
                    logger.info("Đã xóa dữ liệu quá hạn lưu trữ: %s", counts)
            finally:
                db.close()
        except Exception:  # pragma: no cover - không để vòng lặp chết
            logger.exception("Tác vụ xóa dữ liệu định kỳ lỗi")
        await asyncio.sleep(interval_sec)


def _install_win_proactor_silence() -> tuple[asyncio.AbstractEventLoop, object] | None:
    """Bỏ qua riêng ConnectionResetError vô hại từ _ProactorBasePipeTransport._call_connection_lost trên Windows."""
    if sys.platform != "win32":
        return None
    loop = asyncio.get_running_loop()
    prev_handler = loop.get_exception_handler()

    def _handler(lp: asyncio.AbstractEventLoop, context: dict) -> None:
        exc = context.get("exception")
        target = f"{context.get('message', '')} {context.get('handle', '')!r}"
        if isinstance(exc, ConnectionResetError) and "_call_connection_lost" in target:
            return
        if prev_handler is not None:
            prev_handler(lp, context)
        else:
            lp.default_exception_handler(context)

    loop.set_exception_handler(_handler)
    return loop, prev_handler


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    saved_handler = _install_win_proactor_silence()
    task = asyncio.create_task(_retention_loop(get_settings().purge_interval_sec))
    try:
        yield
    finally:
        task.cancel()
        with suppress(asyncio.CancelledError):
            await task
        if saved_handler is not None:
            saved_handler[0].set_exception_handler(saved_handler[1])


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="OGK-Server",
        description="OpenGuard Kids — công cụ đồng hành, không phải phần mềm theo dõi lén.",
        version="1.0.0",
        lifespan=lifespan,
        docs_url=None if settings.is_production else "/docs",
        redoc_url=None,
    )

    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
        # Không chép lại giá trị đầu vào: (1) NaN/Infinity làm JSON lỗi → 500;
        # (2) tránh dội ngược dữ liệu nhạy cảm (vd. parent_password khi /device/uninstall sai kiểu).
        errors = [
            {"loc": list(e.get("loc", ())), "msg": str(e.get("msg", "")), "type": str(e.get("type", ""))}
            for e in exc.errors()
        ]
        return JSONResponse({"detail": errors}, status_code=422)

    @app.middleware("http")
    async def security_middleware(request: Request, call_next):
        # Giới hạn tần suất chung theo IP (đăng nhập & ghép đôi có giới hạn chặt hơn riêng)
        if not request.url.path.startswith("/static/"):
            if not rate_limiter.hit(f"api:{client_ip(request)}", settings.rate_limit_api_per_min):
                return JSONResponse({"detail": "Quá nhiều yêu cầu, thử lại sau."}, status_code=429)
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Cache-Control", "no-store")
        if request.url.path == "/docs" and not settings.is_production:
            # Swagger UI của FastAPI (chỉ bật ở dev) tải tài nguyên từ jsDelivr & dùng script khởi tạo inline
            csp = (
                "default-src 'self'; "
                "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
                "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
                "img-src 'self' data: https://fastapi.tiangolo.com; "
                "frame-ancestors 'none'; form-action 'self'"
            )
        else:
            # 'unsafe-hashes' + hash: chỉ cho phép đúng 1 handler inline `this.form.submit()`
            # (ô chọn trẻ trong parent_dashboard.html), mọi script inline khác vẫn bị chặn.
            csp = (
                f"default-src 'self'; script-src 'self' 'unsafe-hashes' '{_SELECT_SUBMIT_HASH}'; "
                "style-src 'self' 'unsafe-inline'; "
                "img-src 'self' data:; frame-ancestors 'none'; form-action 'self'"
            )
        response.headers.setdefault("Content-Security-Policy", csp)
        if request.url.scheme == "https":
            response.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
        return response

    for r in (auth, enroll, policy, events, commands, reports, rewards, audit, web):
        app.include_router(r.router)
    mount_dashboard(app)
    return app


app = create_app()
