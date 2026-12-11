"""Kết nối SQLite với chế độ WAL và phiên SQLAlchemy."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.config import get_settings


class Base(DeclarativeBase):
    pass


_engine: Engine | None = None
_SessionLocal: sessionmaker[Session] | None = None


def _set_sqlite_pragmas(dbapi_conn, _record) -> None:  # pragma: no cover - gọi bởi SQLAlchemy
    cur = dbapi_conn.cursor()
    cur.execute("PRAGMA journal_mode=WAL;")      # đọc/ghi đồng thời (Agent heartbeat + Dashboard)
    cur.execute("PRAGMA synchronous=NORMAL;")
    cur.execute("PRAGMA foreign_keys=ON;")       # bảo đảm xóa dây chuyền khi gỡ dữ liệu trẻ
    cur.execute("PRAGMA busy_timeout=5000;")
    cur.close()


def configure_engine(database_url: str | None = None) -> Engine:
    """Khởi tạo (hoặc khởi tạo lại trong kiểm thử) engine & session factory."""
    global _engine, _SessionLocal
    url = database_url or get_settings().database_url
    connect_args: dict = {}
    if url.startswith("sqlite"):
        connect_args["check_same_thread"] = False
        path_part = url.split("sqlite:///", 1)[-1]
        if path_part and path_part != ":memory:":
            Path(path_part).parent.mkdir(parents=True, exist_ok=True)

    if _engine is not None:
        _engine.dispose()
    _engine = create_engine(url, connect_args=connect_args, future=True)
    if url.startswith("sqlite"):
        event.listen(_engine, "connect", _set_sqlite_pragmas)
    _SessionLocal = sessionmaker(bind=_engine, autoflush=False, expire_on_commit=False)
    return _engine


def get_engine() -> Engine:
    if _engine is None:
        configure_engine()
    assert _engine is not None
    return _engine


def SessionLocal() -> Session:  # noqa: N802 - giữ tên quen thuộc của SQLAlchemy
    if _SessionLocal is None:
        configure_engine()
    assert _SessionLocal is not None
    return _SessionLocal()


def init_db() -> None:
    """Tạo bảng (migration khởi tạo). Xem server/migrations/README.md."""
    import app.models  # noqa: F401 - đăng ký metadata

    Base.metadata.create_all(bind=get_engine())


def get_db() -> Iterator[Session]:
    """FastAPI dependency: một phiên DB cho mỗi request."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
