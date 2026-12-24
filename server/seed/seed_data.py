"""Script khởi tạo dữ liệu mẫu (seed) và tài khoản demo cho OGK-Server.

Chạy từ thư mục ``server``::

    python -m seed.seed_data            # tạo bảng + nạp phân loại + tài khoản demo + dữ liệu mẫu
    python -m seed.seed_data --reset    # xóa CSDL cũ rồi tạo lại từ đầu
    python -m seed.seed_data --no-sample  # chỉ tài khoản + phân loại, không sinh sự kiện mẫu

Tài khoản demo (khớp /README.md — CHỈ dùng trong môi trường lab):
    parent_demo / OgkParent@2026   (phụ huynh, 2 trẻ)
    child_demo  / OgkChild@2026!   (child-view của Bé Minh)
    admin_demo  / OgkAdmin@2026    (quản trị)
"""

from __future__ import annotations

import argparse
import csv
import random
import sys
import uuid
from datetime import timedelta
from pathlib import Path

SERVER_DIR = Path(__file__).resolve().parents[1]
if str(SERVER_DIR) not in sys.path:
    sys.path.insert(0, str(SERVER_DIR))

from sqlalchemy import select  # noqa: E402
from sqlalchemy.orm import Session  # noqa: E402

from app.config import get_settings  # noqa: E402
from app.database import Base, SessionLocal, get_engine, init_db  # noqa: E402
from app.models import (  # noqa: E402
    Child,
    ChildRequest,
    DailyUsage,
    Device,
    DomainCategory,
    Event,
    User,
    utcnow,
)
from app.security import encrypt_field, hash_device_secret, hash_password  # noqa: E402
from app.services import audit, child_display_name, get_or_create_policy, local_now  # noqa: E402

SEED_DIR = Path(__file__).resolve().parent
CATEGORIES_CSV = SEED_DIR / "domain_categories.csv"

DEMO_ACCOUNTS = {
    "parent": ("parent_demo", "OgkParent@2026"),
    "child-view": ("child_demo", "OgkChild@2026!"),
    "admin": ("admin_demo", "OgkAdmin@2026"),
}


def load_domain_categories(db: Session, csv_path: Path = CATEGORIES_CSV) -> int:
    """Nạp/cập nhật bảng phân loại tên miền (idempotent)."""
    existing = {d.domain: d for d in db.scalars(select(DomainCategory)).all()}
    count = 0
    with csv_path.open(encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            domain = row["domain"].strip().lower()
            if not domain:
                continue
            rec = existing.get(domain) or DomainCategory(domain=domain)
            rec.category = row["category"].strip()
            rec.tag = (row.get("tag") or "").strip()
            rec.default_action_6_11 = row["default_action_6_11"].strip()
            db.add(rec)
            count += 1
    db.commit()
    return count


def _get_or_create_user(db: Session, username: str, password: str, role: str, **extra) -> User:
    user = db.scalar(select(User).where(User.username == username))
    if user is None:
        user = User(username=username, password_hash=hash_password(password), role=role, **extra)
        db.add(user)
        db.flush()
    return user


def _get_or_create_child(db: Session, parent: User, name: str, age_group: str) -> Child:
    for child in parent.children:
        if child_display_name(child) == name:
            return child
    child = Child(parent_id=parent.id, display_name_enc=encrypt_field(name, aad="child.name"),
                  age_group=age_group)
    db.add(child)
    db.flush()
    db.refresh(parent)
    return child


def create_demo_accounts(db: Session) -> dict[str, object]:
    pu, pp = DEMO_ACCOUNTS["parent"]
    parent = _get_or_create_user(db, pu, pp, "parent")
    minh = _get_or_create_child(db, parent, "Bé Minh", "6-11")
    an = _get_or_create_child(db, parent, "Bé An", "12-15")
    cu, cp = DEMO_ACCOUNTS["child-view"]
    child_user = _get_or_create_user(db, cu, cp, "child-view", child_id=minh.id, parent_id=parent.id)
    au, ap = DEMO_ACCOUNTS["admin"]
    admin = _get_or_create_user(db, au, ap, "admin")
    for c in (minh, an):
        get_or_create_policy(db, c)
    db.commit()
    return {"parent": parent, "child_user": child_user, "admin": admin, "children": [minh, an]}


def create_sample_activity(db: Session, child: Child, days: int = 7) -> None:
    """Sinh dữ liệu hoạt động MẪU (chỉ metadata theo lược đồ F3) để demo biểu đồ."""
    if db.scalar(select(Device).where(Device.child_id == child.id)) is not None:
        return  # đã có dữ liệu
    rnd = random.Random(20261211)
    device = Device(child_id=child.id, name="PC Học Tập Phòng Khách",
                    fingerprint_hash=hash_device_secret("fp:demo-" + child.id))
    db.add(device)
    db.flush()
    pol = get_or_create_policy(db, child)

    apps = [("msedge.exe", 30), ("scratch.exe", 15), ("winword.exe", 10), ("geogebra.exe", 8)]
    domains = ["olm.vn", "khanacademy.org", "wikipedia.org", "hocmai.vn", "youtubekids.com"]
    blocked = ["roblox.com", "tiktok.com", "restricted-sim-01.test"]
    today = local_now().date()
    for back in range(days - 1, -1, -1):
        day = today - timedelta(days=back)
        minutes = rnd.randint(45, 110)
        db.add(DailyUsage(child_id=child.id, device_id=device.id, day=day.isoformat(),
                          used_seconds=minutes * 60))
        base = utcnow() - timedelta(days=back, hours=3)
        for name, avg in apps:
            db.add(Event(idempotency_key=str(uuid.uuid4()), ts=base, device_id=device.id,
                         child_id=child.id, type="app_stop", subject=name,
                         duration_sec=max(60, int(rnd.gauss(avg, 4)) * 60), policy_id=pol.id))
        for d in domains:
            for _ in range(rnd.randint(1, 4)):
                db.add(Event(idempotency_key=str(uuid.uuid4()), ts=base, device_id=device.id,
                             child_id=child.id, type="domain_query", subject=d, duration_sec=0,
                             policy_id=pol.id))
        if back % 2 == 0:
            db.add(Event(idempotency_key=str(uuid.uuid4()), ts=base, device_id=device.id,
                         child_id=child.id, type="blocked_domain", subject=rnd.choice(blocked),
                         duration_sec=0, policy_id=pol.id))

    db.add(ChildRequest(child_id=child.id, device_id=device.id, kind="extra_time", requested_minutes=15,
                        reason_enc=encrypt_field("Con đang làm nốt bài tập Toán trên OLM", aad="request.reason")))
    db.add(ChildRequest(child_id=child.id, device_id=device.id, kind="false_positive",
                        subject="scratch.mit.edu",
                        reason_enc=encrypt_field("Trang lập trình thầy cô giao", aad="request.reason")))
    db.commit()


def run(reset: bool = False, sample: bool = True, allow_production: bool = False) -> dict[str, object]:
    settings = get_settings()
    if settings.is_production and not allow_production:
        raise RuntimeError(
            "Từ chối chạy seed tài khoản demo khi OGK_ENV=production "
            "(truyền --allow-production nếu thực sự cố ý)."
        )
    if reset:
        url = settings.database_url
        if url.startswith("sqlite:///") and ":memory:" not in url:
            get_engine().dispose()
            db_file = Path(url.split("sqlite:///", 1)[1].split("?", 1)[0])
            for suffix in ("", "-wal", "-shm"):
                Path(str(db_file) + suffix).unlink(missing_ok=True)
        else:
            Base.metadata.drop_all(bind=get_engine())
    init_db()
    db = SessionLocal()
    try:
        n = load_domain_categories(db)
        demo = create_demo_accounts(db)
        if sample:
            create_sample_activity(db, demo["children"][0])
        parent = demo["parent"]
        audit(db, request=None, actor=parent, action="seed_demo_data", ip="127.0.0.1",
              new_value={"domain_categories": n})
        db.commit()
        return {"domain_categories": n, "children": len(demo["children"])}
    finally:
        db.close()


def main() -> None:
    ap = argparse.ArgumentParser(description="Seed dữ liệu demo OGK-Server")
    ap.add_argument("--reset", action="store_true", help="Xóa toàn bộ bảng rồi tạo lại")
    ap.add_argument("--no-sample", action="store_true", help="Không sinh sự kiện mẫu")
    ap.add_argument("--allow-production", action="store_true", help="Cho phép seed khi OGK_ENV=production")
    args = ap.parse_args()
    res = run(reset=args.reset, sample=not args.no_sample, allow_production=args.allow_production)
    print(f"CSDL: {get_settings().database_url}")
    print(f"Đã nạp {res['domain_categories']} tên miền phân loại, {res['children']} hồ sơ trẻ.")
    for role, (u, p) in DEMO_ACCOUNTS.items():
        print(f"  {role:<10} {u:<12} {p}")


if __name__ == "__main__":
    main()
