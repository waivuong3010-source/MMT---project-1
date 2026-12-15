"""Gắn Dashboard Jinja2 (thư mục /dashboard của Thành viên 3) vào OGK-Server với dữ liệu thật.

Thay thế ``dashboard/preview_server.py`` (dữ liệu giả) bằng truy vấn CSDL: mọi trang đều
qua kiểm tra phiên, phân quyền và sở hữu (chống IDOR); mọi form POST đều kiểm tra CSRF.
"""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import quote, unquote

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import get_db
from app.models import Child
from app.routers.audit import CHILD_VISIBLE_PREFIXES, audit_query
from app.routers.auth import set_pre_csrf_cookie
from app.routers.commands import send_command
from app.routers.enroll import create_child_profile, create_enroll_code, revoke_device, serialize_child
from app.routers.reports import decide_request, report_to_csv, wipe_child
from app.security import (
    AuthContext,
    get_owned_child,
    get_owned_device,
    new_token,
    optional_auth,
    owned_children_stmt,
    require_csrf,
)
from app.services import (
    audit,
    build_report,
    get_or_create_policy,
    publish_policy,
    purge_expired,
    serialize_audit,
    child_display_name,
    serialize_device,
    signed_policy_document,
)
from dashboard.app_adapter import DashboardRenderer, parse_policy_form

router = APIRouter(include_in_schema=False)
RENDERER = DashboardRenderer()
FLASH_COOKIE = "ogk_flash"

# Trang khi phụ huynh chưa có hồ sơ trẻ nào (template của TV3 giả định luôn có selected_child)
NO_CHILD_TEMPLATE = RENDERER.env.from_string("""{% extends "base.html" %}
{% block title %}Tạo hồ sơ trẻ — OGK{% endblock %}
{% block header_title %}Bắt đầu: tạo hồ sơ trẻ{% endblock %}
{% block content %}
{% if flash_message %}<div class="alert alert-{{ flash_level }}">{{ flash_message }}</div>{% endif %}
<section class="card">
  <h2>Chưa có hồ sơ trẻ nào</h2>
  {% if role == 'parent' %}
  <p class="muted">Tạo hồ sơ cho con trước, sau đó tạo mã ghép đôi để cài OGK-Agent trên máy của con.</p>
  <form method="post" action="/dashboard/children">
    <input type="hidden" name="csrf_token" value="{{ csrf_token }}" />
    <label>Tên gọi của trẻ <input type="text" name="display_name" required maxlength="60" /></label>
    <label>Nhóm tuổi
      <select name="age_group"><option value="6-11">6–11 tuổi</option><option value="12-15">12–15 tuổi</option></select>
    </label>
    <button type="submit" class="btn btn-primary">Tạo hồ sơ trẻ</button>
  </form>
  {% else %}
  <p class="muted">Tài khoản này chưa quản lý hồ sơ trẻ nào.</p>
  {% endif %}
</section>
{% endblock %}""")


def _html(html: str, code: int = 200) -> HTMLResponse:
    return HTMLResponse(html, status_code=code)


def _redirect(url: str, flash: str | None = None, level: str = "success") -> RedirectResponse:
    resp = RedirectResponse(url, status_code=status.HTTP_303_SEE_OTHER)
    if flash:
        resp.set_cookie(FLASH_COOKIE, quote(json.dumps({"m": flash, "l": level})), max_age=30,
                        httponly=True, secure=get_settings().cookie_secure, samesite="lax", path="/")
    return resp


def _pop_flash(request: Request) -> dict[str, Any]:
    raw = request.cookies.get(FLASH_COOKIE)
    if not raw:
        return {"flash_message": None, "flash_level": "info"}
    try:
        data = json.loads(unquote(raw))
        level = data.get("l") if data.get("l") in ("success", "info", "warning", "danger") else "info"
        return {"flash_message": str(data.get("m", ""))[:300], "flash_level": level}
    except Exception:
        return {"flash_message": None, "flash_level": "info"}


def _render(request: Request, template: str, ctx: dict[str, Any]) -> HTMLResponse:
    resp = _html(RENDERER.render(template, {**_pop_flash(request), **ctx}))
    resp.delete_cookie(FLASH_COOKIE, path="/")
    return resp


def _parent_context(db: Session, auth: AuthContext, child_id: str | None) -> dict[str, Any]:
    children_rows = db.scalars(owned_children_stmt(auth.user).order_by(Child.created_at)).all()
    children = [serialize_child(db, c) for c in children_rows]
    selected_row = None
    if child_id:
        selected_row = get_owned_child(db, auth.user, child_id)
    elif children_rows:
        selected_row = children_rows[0]
    ctx: dict[str, Any] = {
        "user": auth.user.username,
        "role": auth.role,
        "csrf_token": auth.session.csrf_token,
        "children": children,
        "selected_child": None,
        "selected_child_id": "",
        "policy": {},
        "devices": [],
        "requests_list": [],
        "pending_requests_count": 0,
        "report": build_report(db, "__none__"),
        "audit_logs": [],
    }
    if selected_row is None:
        return ctx
    selected = next((c for c in children if c["child_id"] == selected_row.id), None) or serialize_child(
        db, selected_row
    )
    pol = get_or_create_policy(db, selected_row)
    report = build_report(db, selected_row.id, 7)
    requests_list = report["requests"]
    ctx.update(
        {
            "selected_child": selected,
            "selected_child_id": selected_row.id,
            "policy": signed_policy_document(db, pol),
            "devices": [
                {**dev, "last_heartbeat": dev["last_heartbeat"] or "chưa kết nối"}
                for dev in (serialize_device(d) for d in selected_row.devices if d.revoked_at is None)
            ],
            "requests_list": requests_list,
            "pending_requests_count": sum(1 for r in requests_list if r["status"] == "pending"),
            "report": report,
            "audit_logs": [
                serialize_audit(a) for a in db.scalars(audit_query(db, auth.user, selected_row.id, 50))
            ],
        }
    )
    db.commit()
    return ctx


def _need_parent(auth: AuthContext | None) -> Response | None:
    if auth is None:
        return _redirect("/login")
    if auth.role == "child-view":
        return _redirect("/child-view")
    return None


# ---------------------------------------------------------------------------
# Trang GET
# ---------------------------------------------------------------------------
@router.get("/")
def root(auth: AuthContext | None = Depends(optional_auth)):
    if auth is None:
        return _redirect("/login")
    return _redirect("/child-view" if auth.role == "child-view" else "/dashboard")


@router.get("/login")
def login_page(request: Request, error: str | None = None):
    token = new_token(24)
    html = RENDERER.render("login.html", {"user": None, "role": None, "csrf_token": token,
                                          "error": error[:200] if error else None})
    resp = _html(html)
    set_pre_csrf_cookie(resp, token)
    return resp


def _page(template: str, tab: str):
    def handler(
        request: Request,
        child_id: str | None = None,
        auth: AuthContext | None = Depends(optional_auth),
        db: Session = Depends(get_db),
    ):
        if (redir := _need_parent(auth)) is not None:
            return redir
        ctx = _parent_context(db, auth, child_id)
        ctx["active_tab"] = tab
        if ctx["selected_child"] is None:
            resp = _html(NO_CHILD_TEMPLATE.render(**{**_pop_flash(request), **ctx}))
            resp.delete_cookie(FLASH_COOKIE, path="/")
            return resp
        return _render(request, template, ctx)

    return handler


router.add_api_route("/dashboard", _page("parent_dashboard.html", "overview"), methods=["GET"])
router.add_api_route("/dashboard/policy", _page("policy.html", "policy"), methods=["GET"])
router.add_api_route("/dashboard/requests", _page("requests.html", "requests"), methods=["GET"])
router.add_api_route("/dashboard/reports", _page("reports.html", "reports"), methods=["GET"])


@router.get("/dashboard/reports/export.csv")
def export_csv(
    child_id: str | None = None,
    auth: AuthContext | None = Depends(optional_auth),
    db: Session = Depends(get_db),
):
    if auth is None:
        return _redirect("/login")
    ids = [child_id] if child_id else [c.id for c in db.scalars(owned_children_stmt(auth.user))][:1]
    if not ids:
        return _redirect("/dashboard", "Chưa có hồ sơ trẻ.", "warning")
    child = get_owned_child(db, auth.user, ids[0])
    data = report_to_csv(child_display_name(child), build_report(db, child.id, 7))
    return Response(data.encode("utf-8-sig"), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": 'attachment; filename="ogk_weekly_report.csv"'})


@router.get("/child-view")
def child_view(
    request: Request,
    child_id: str | None = None,
    auth: AuthContext | None = Depends(optional_auth),
    db: Session = Depends(get_db),
):
    if auth is None:
        return _redirect("/login")
    target = auth.user.child_id if auth.role == "child-view" else child_id
    if target is None and auth.role == "child-view":
        # tài khoản child-view chưa gắn hồ sơ trẻ: không chuyển về /dashboard (tránh vòng lặp chuyển hướng)
        return _html("<!DOCTYPE html><meta charset='utf-8'><p>Tài khoản chưa được gắn với hồ sơ trẻ nào."
                     " Hãy nhờ Ba/Mẹ kiểm tra.</p>", 403)
    if target is None:
        first = db.scalar(owned_children_stmt(auth.user).order_by(Child.created_at))
        if first is None:
            return _redirect("/dashboard", "Chưa có hồ sơ trẻ.", "warning")
        target = first.id
    child = get_owned_child(db, auth.user, target)
    report = build_report(db, child.id, 1)  # "Hôm nay em đã dùng gì"
    logs = [serialize_audit(a) for a in db.scalars(audit_query(db, auth.user, child.id, 30))]
    if auth.role == "child-view":
        logs = [lg for lg in logs if lg["action_code"].startswith(CHILD_VISIBLE_PREFIXES)]
    ctx = {
        "user": auth.user.username,
        "role": "child-view",
        "csrf_token": auth.session.csrf_token,
        "child": serialize_child(db, child),
        "report": report,
        "audit_logs": logs,
    }
    db.commit()
    return _render(request, "child_view.html", ctx)


# ---------------------------------------------------------------------------
# Form POST (CSRF bắt buộc qua require_csrf)
# ---------------------------------------------------------------------------
@router.post("/dashboard/enroll/code")
async def web_enroll_code(request: Request, auth: AuthContext = Depends(require_csrf),
                          db: Session = Depends(get_db)):
    if (redir := _need_parent(auth)) is not None:
        return redir
    form = await request.form()
    child = get_owned_child(db, auth.user, str(form.get("child_id", "")))
    if auth.role != "parent":
        return _redirect("/dashboard", "Chỉ phụ huynh được tạo mã ghép đôi.", "danger")
    info = create_enroll_code(db, auth.user, child, request)
    ctx = _parent_context(db, auth, child.id)
    ctx.update({"active_tab": "overview", "enroll_code": info["code"], "enroll_ttl_sec": info["ttl_sec"],
                "flash_message": f"Đã tạo mã ghép đôi (hạn {info['ttl_sec'] // 60} phút).",
                "flash_level": "success"})
    return _html(RENDERER.render("parent_dashboard.html", ctx))


@router.post("/dashboard/children")
async def web_create_child(request: Request, auth: AuthContext = Depends(require_csrf),
                           db: Session = Depends(get_db)):
    if (redir := _need_parent(auth)) is not None:
        return redir
    if auth.role != "parent":
        return _redirect("/dashboard", "Chỉ phụ huynh được tạo hồ sơ trẻ.", "danger")
    form = await request.form()
    name = str(form.get("display_name", "")).strip()[:60]
    age_group = str(form.get("age_group", ""))
    if not name or age_group not in ("6-11", "12-15"):
        return _redirect("/dashboard", "Cần tên trẻ và nhóm tuổi hợp lệ.", "danger")
    child = create_child_profile(db, auth.user, name, age_group, request)
    return _redirect(f"/dashboard?child_id={child.id}", f"Đã tạo hồ sơ {name}.")


@router.post("/dashboard/commands/{device_id}")
async def web_command(device_id: str, request: Request, auth: AuthContext = Depends(require_csrf),
                      db: Session = Depends(get_db)):
    if (redir := _need_parent(auth)) is not None:
        return redir
    form = await request.form()
    device = get_owned_device(db, auth.user, device_id)
    res = await send_command(db, auth, device, str(form.get("command", "")).upper(), request)
    msg = f"Đã gửi lệnh {res['action']}" + (" (đã tới máy trẻ qua WebSocket)." if res["delivered"]
                                             else " — thiết bị ngoại tuyến, sẽ giao ở heartbeat kế tiếp.")
    return _redirect(f"/dashboard?child_id={device.child_id}", msg, "success" if res["delivered"] else "warning")


@router.post("/dashboard/devices/{device_id}/revoke")
async def web_revoke(device_id: str, request: Request, auth: AuthContext = Depends(require_csrf),
                     db: Session = Depends(get_db)):
    if (redir := _need_parent(auth)) is not None:
        return redir
    device = get_owned_device(db, auth.user, device_id)
    await revoke_device(db, auth.user, device, request)
    return _redirect(f"/dashboard?child_id={device.child_id}", "Đã thu hồi thiết bị và mọi token.", "info")


@router.post("/dashboard/policy")
async def web_policy(request: Request, auth: AuthContext = Depends(require_csrf),
                     db: Session = Depends(get_db)):
    if (redir := _need_parent(auth)) is not None:
        return redir
    form = await request.form()
    child = get_owned_child(db, auth.user, str(form.get("child_id", "")))
    current = signed_policy_document(db, get_or_create_policy(db, child))
    flat: dict[str, Any] = {k: v for k, v in form.items()}
    flat["blocked_categories"] = form.getlist("blocked_categories")
    try:
        parsed = parse_policy_form(flat, current)
        changes = {k: parsed[k] for k in (
            "age_group", "daily_quota_weekday_min", "daily_quota_weekend_min", "schedule_matrix_7x48",
            "blocked_apps", "blocked_categories", "custom_blocked_domains", "safesearch_enforced",
            "offline_grace_days", "offline_fallback")}
        doc = publish_policy(db, child=child, changes=changes, actor=auth.user, request=request)
    except ValueError as exc:
        db.rollback()
        return _redirect(f"/dashboard/policy?child_id={child.id}", f"Lỗi dữ liệu: {exc}", "danger")
    except HTTPException as exc:  # 422 từ validate_policy_changes
        db.rollback()
        return _redirect(f"/dashboard/policy?child_id={child.id}", f"Lỗi dữ liệu: {exc.detail}", "danger")
    if doc["policy_version"] == current["policy_version"]:
        return _redirect(f"/dashboard/policy?child_id={child.id}",
                         f"Không có thay đổi — giữ nguyên chính sách v{doc['policy_version']}.", "info")
    return _redirect(f"/dashboard/policy?child_id={child.id}",
                     f"Đã phát hành chính sách v{doc['policy_version']} (đã ký HMAC). "
                     "Máy trẻ nhận trong ≤ 60 giây.")


@router.post("/dashboard/requests/{req_id}/decide")
async def web_decide(req_id: str, request: Request, auth: AuthContext = Depends(require_csrf),
                     db: Session = Depends(get_db)):
    if (redir := _need_parent(auth)) is not None:
        return redir
    form = await request.form()
    decision = str(form.get("decision", ""))
    if decision not in ("approved", "denied"):
        return _redirect("/dashboard/requests", "Quyết định không hợp lệ.", "danger")
    try:
        res = await decide_request(db, auth.user, req_id, decision, str(form.get("note", ""))[:300], request)
    except HTTPException as exc:
        db.rollback()
        return _redirect("/dashboard/requests", f"Không xử lý được: {exc.detail}", "danger")
    return _redirect(f"/dashboard/requests?child_id={res['child_id']}",
                     f"Đã {'đồng ý' if decision == 'approved' else 'từ chối'} yêu cầu của con.")


@router.post("/dashboard/children/{child_id}/wipe")
async def web_wipe(child_id: str, request: Request, auth: AuthContext = Depends(require_csrf),
                   db: Session = Depends(get_db)):
    if (redir := _need_parent(auth)) is not None:
        return redir
    child = get_owned_child(db, auth.user, child_id)
    res = await wipe_child(db, auth.user, child, request)
    return _redirect(f"/dashboard/reports?child_id={child.id}",
                     f"Đã xóa {res['deleted']['events']} sự kiện trên server và gửi lệnh WIPE_LOCAL_DATA "
                     f"tới {res['agents_notified']} thiết bị.")


@router.post("/dashboard/admin/purge")
async def web_admin_purge(request: Request, auth: AuthContext = Depends(require_csrf),
                          db: Session = Depends(get_db)):
    if auth.role != "admin":
        return _redirect("/dashboard/reports", "Chỉ tài khoản Quản trị (admin) được chạy tác vụ này.", "danger")
    counts = purge_expired(db)
    audit(db, request=request, actor=auth.user, action="retention_purge_manual", new_value=counts)
    db.commit()
    return _redirect("/dashboard/reports", f"Đã dọn dữ liệu quá hạn 90 ngày: {counts}.", "success")


@router.get("/healthz")
def healthz(db: Session = Depends(get_db)) -> dict[str, Any]:
    db.execute(select(1))
    return {"ok": True}
