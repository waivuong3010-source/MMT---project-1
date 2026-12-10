"""Bộ công cụ kiểm thử dùng chung cho OGK-Server (Thành viên 2).

Cần cài server/requirements.txt (FastAPI, SQLAlchemy, argon2-cffi, cryptography). Nếu thiếu,
các test server sẽ tự bỏ qua (skip) để không làm hỏng bộ test của Agent/Dashboard.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any

import pytest

REPO_DIR = Path(__file__).resolve().parents[1]
SERVER_DIR = REPO_DIR / "server"
AGENT_DIR = REPO_DIR / "agent"
for p in (SERVER_DIR, AGENT_DIR, REPO_DIR):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

# Khóa CHỈ dành cho kiểm thử (đặt trước khi app.config được nạp)
TEST_HMAC_SECRET = "ogk-test-hmac-secret-0123456789abcdef"
os.environ.setdefault("OGK_ENV", "dev")
os.environ.setdefault("OGK_HMAC_SECRET", TEST_HMAC_SECRET)
os.environ.setdefault("OGK_AES_KEY", "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=")
os.environ.setdefault("OGK_DEVICE_PEPPER", "ogk-test-pepper")

pytest.importorskip("sqlalchemy")
pytest.importorskip("argon2")
pytest.importorskip("fastapi")

from fastapi.testclient import TestClient  # noqa: E402

from app.config import reset_settings_cache  # noqa: E402

reset_settings_cache()

from app import database  # noqa: E402
from app.security import rate_limiter  # noqa: E402

PARENT = ("parent_demo", "OgkParent@2026")
CHILD = ("child_demo", "OgkChild@2026!")
ADMIN = ("admin_demo", "OgkAdmin@2026")


def make_server(tmp_path: Path, sample: bool = False) -> TestClient:
    """CSDL SQLite riêng cho mỗi test + seed tài khoản demo & 234 tên miền phân loại."""
    database.configure_engine(f"sqlite:///{(tmp_path / 'ogk_test.db').as_posix()}")
    rate_limiter.reset()
    from seed.seed_data import run

    run(reset=False, sample=sample)
    from app.main import app

    return TestClient(app, base_url="https://testserver")


def login(client: TestClient, username: str, password: str) -> dict[str, Any]:
    pre = client.get("/auth/csrf").json()["csrf_token"]
    resp = client.post(
        "/auth/login",
        json={"username": username, "password": password},
        headers={"X-CSRF-Token": pre},
    )
    return {"status": resp.status_code, **(resp.json() if resp.headers.get("content-type", "").startswith("application/json") else {})}


def csrf_headers(info: dict[str, Any]) -> dict[str, str]:
    return {"X-CSRF-Token": info["csrf_token"]}


def first_child_id(client: TestClient) -> str:
    return client.get("/children").json()["children"][0]["child_id"]


def create_enroll_code(client: TestClient, info: dict[str, Any], child_id: str) -> str:
    resp = client.post("/enroll/code", json={"child_id": child_id}, headers=csrf_headers(info))
    assert resp.status_code == 201, resp.text
    return resp.json()["code"]
