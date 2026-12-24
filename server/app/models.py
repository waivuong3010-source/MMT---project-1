"""Mô hình SQLAlchemy hỗ trợ 1 phụ huynh : n trẻ : m thiết bị, chính sách, sự kiện và audit log.

Nguyên tắc tối thiểu dữ liệu (NT2): bảng ``events`` chỉ có đúng 7 trường nghiệp vụ của
lược đồ F3 (ts, device_id, child_id, type, subject, duration_sec, policy_id) cộng khóa
kỹ thuật ``id`` và ``idempotency_key`` (chống đếm trùng khi đồng bộ sau ngoại tuyến).
Các trường do người dùng nhập tự do (tên hiển thị của trẻ, lý do xin giờ, ghi chú của
phụ huynh) được mã hóa AES-GCM (hậu tố ``_enc``). Bí mật thiết bị/token chỉ lưu dạng băm.
"""

from __future__ import annotations

import secrets
from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base

ROLES = ("parent", "child-view", "admin")

EVENT_TYPES = (
    "app_start",
    "app_stop",
    "domain_query",
    "blocked_app",
    "blocked_domain",
    "quota_warning",
    "locked",
    "unlock_request",
    "override_granted",
)

COMMAND_ACTIONS = ("LOCK_NOW", "UNLOCK_NOW", "ADD_15_MIN", "WIPE_LOCAL_DATA")
REQUEST_KINDS = ("extra_time", "false_positive")
REQUEST_STATUSES = ("pending", "approved", "denied")
REWARD_STATUSES = ("assigned", "submitted", "approved", "rejected")


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)  # lưu UTC "naive" trong SQLite


def new_id(prefix: str) -> str:
    return f"{prefix}_{secrets.token_hex(6)}"


class User(Base):
    """Tài khoản đăng nhập dashboard: parent, child-view (gắn với 1 trẻ) hoặc admin."""

    __tablename__ = "users"
    __table_args__ = (CheckConstraint(f"role IN {ROLES}", name="ck_users_role"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=lambda: new_id("usr"))
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(256))
    role: Mapped[str] = mapped_column(String(16))
    # child-view: trỏ tới trẻ được xem và phụ huynh sở hữu trẻ đó
    child_id: Mapped[str | None] = mapped_column(
        ForeignKey("children.id", ondelete="CASCADE", use_alter=True, name="fk_users_child_id"),
        nullable=True,
    )
    parent_id: Mapped[str | None] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=True
    )
    failed_login_count: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    totp_secret_enc: Mapped[str | None] = mapped_column(Text, nullable=True)  # AES-GCM (F5 2FA)
    totp_pending_secret_enc: Mapped[str | None] = mapped_column(Text, nullable=True)  # Bí mật TOTP chờ xác minh
    totp_enabled: Mapped[bool] = mapped_column(Boolean, default=False, server_default="0")
    totp_last_step: Mapped[int | None] = mapped_column(Integer, nullable=True)  # Chống replay mã TOTP
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    children: Mapped[list["Child"]] = relationship(
        back_populates="parent", foreign_keys="Child.parent_id", cascade="all, delete-orphan"
    )


class Child(Base):
    __tablename__ = "children"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=lambda: new_id("child"))
    parent_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    display_name_enc: Mapped[str] = mapped_column(Text)  # AES-GCM
    age_group: Mapped[str] = mapped_column(String(8), default="6-11")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    parent: Mapped[User] = relationship(back_populates="children", foreign_keys=[parent_id])
    devices: Mapped[list["Device"]] = relationship(
        back_populates="child", cascade="all, delete-orphan"
    )
    policy: Mapped["Policy | None"] = relationship(
        back_populates="child", cascade="all, delete-orphan", uselist=False
    )


class Device(Base):
    __tablename__ = "devices"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=lambda: new_id("dev"))
    child_id: Mapped[str] = mapped_column(ForeignKey("children.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(80), default="Máy tính của trẻ")
    fingerprint_hash: Mapped[str] = mapped_column(String(64))  # HMAC-SHA256(pepper, fingerprint)
    enrolled_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    consent_user_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    consent_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    last_heartbeat_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_policy_version: Mapped[int] = mapped_column(Integer, default=0)
    used_seconds_today: Mapped[int] = mapped_column(Integer, default=0)
    is_locked: Mapped[bool] = mapped_column(Boolean, default=False)
    clock_skew_sec: Mapped[int] = mapped_column(Integer, default=0)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    child: Mapped[Child] = relationship(back_populates="devices")


class EnrollCode(Base):
    """Mã ghép đôi 8 ký tự (chỉ lưu bản băm), hạn 10 phút, dùng 1 lần."""

    __tablename__ = "enroll_codes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    code_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    child_id: Mapped[str] = mapped_column(ForeignKey("children.id", ondelete="CASCADE"))
    created_by: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    created_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime)
    used_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class DeviceToken(Base):
    """Access token 15 phút / refresh token dài hạn (chỉ lưu SHA-256 của token)."""

    __tablename__ = "device_tokens"
    __table_args__ = (CheckConstraint("kind IN ('access','refresh')", name="ck_token_kind"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    device_id: Mapped[str] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(8))
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class Policy(Base):
    """Chính sách hiện hành của mỗi trẻ (JSON chuẩn TECH_CONTRACT §2) kèm version & HMAC."""

    __tablename__ = "policies"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=lambda: new_id("pol"))
    child_id: Mapped[str] = mapped_column(
        ForeignKey("children.id", ondelete="CASCADE"), unique=True, index=True
    )
    version: Mapped[int] = mapped_column(Integer, default=1)
    body_json: Mapped[str] = mapped_column(Text)  # không gồm signature_hmac
    signature_hmac: Mapped[str] = mapped_column(String(64))
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    updated_by: Mapped[str | None] = mapped_column(String(32), nullable=True)

    child: Mapped[Child] = relationship(back_populates="policy")


class Event(Base):
    """Sự kiện sử dụng — CHỈ 7 trường F3 + khóa kỹ thuật (NT2)."""

    __tablename__ = "events"
    __table_args__ = (
        CheckConstraint(f"type IN {EVENT_TYPES}", name="ck_events_type"),
        Index("ix_events_child_ts", "child_id", "ts"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    idempotency_key: Mapped[str] = mapped_column(String(64), unique=True)
    ts: Mapped[datetime] = mapped_column(DateTime, index=True)
    device_id: Mapped[str] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"))
    child_id: Mapped[str] = mapped_column(ForeignKey("children.id", ondelete="CASCADE"))
    type: Mapped[str] = mapped_column(String(24))
    subject: Mapped[str] = mapped_column(String(253))
    duration_sec: Mapped[int] = mapped_column(Integer, default=0)
    policy_id: Mapped[str] = mapped_column(String(32))


class DailyUsage(Base):
    """Tổng thời gian sử dụng mỗi ngày của từng thiết bị (từ heartbeat ``used_seconds_today``).

    Là số liệu tổng hợp (không phải dữ liệu thô), phục vụ biểu đồ ngày/tuần và quota.
    """

    __tablename__ = "daily_usage"
    __table_args__ = (UniqueConstraint("device_id", "day", name="uq_daily_usage_device_day"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    child_id: Mapped[str] = mapped_column(ForeignKey("children.id", ondelete="CASCADE"), index=True)
    device_id: Mapped[str] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"))
    day: Mapped[str] = mapped_column(String(10))  # YYYY-MM-DD theo giờ địa phương của gia đình
    used_seconds: Mapped[int] = mapped_column(Integer, default=0)


class DailyAppGroupUsage(Base):
    """Bộ đếm thời lượng độc lập theo từng nhóm ứng dụng (F1 NÊN CÓ: Học tập, Trò chơi...)."""

    __tablename__ = "daily_app_group_usage"
    __table_args__ = (
        UniqueConstraint("device_id", "day", "group_id", name="uq_daily_group_usage_device_day_group"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    child_id: Mapped[str] = mapped_column(ForeignKey("children.id", ondelete="CASCADE"), index=True)
    device_id: Mapped[str] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"))
    day: Mapped[str] = mapped_column(String(10))
    group_id: Mapped[str] = mapped_column(String(32))
    used_seconds: Mapped[int] = mapped_column(Integer, default=0, server_default="0")


class ChildRequest(Base):
    """Yêu cầu của trẻ (NT3): 'Xin thêm giờ' hoặc 'Em nghĩ trang này bị chặn nhầm'."""

    __tablename__ = "child_requests"
    __table_args__ = (
        CheckConstraint(f"kind IN {REQUEST_KINDS}", name="ck_req_kind"),
        CheckConstraint(f"status IN {REQUEST_STATUSES}", name="ck_req_status"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=lambda: new_id("req"))
    child_id: Mapped[str] = mapped_column(ForeignKey("children.id", ondelete="CASCADE"), index=True)
    device_id: Mapped[str | None] = mapped_column(
        ForeignKey("devices.id", ondelete="SET NULL"), nullable=True
    )
    kind: Mapped[str] = mapped_column(String(16))
    requested_minutes: Mapped[int | None] = mapped_column(Integer, nullable=True)
    subject: Mapped[str | None] = mapped_column(String(253), nullable=True)
    reason_enc: Mapped[str | None] = mapped_column(Text, nullable=True)  # AES-GCM
    status: Mapped[str] = mapped_column(String(10), default="pending")
    parent_note_enc: Mapped[str | None] = mapped_column(Text, nullable=True)  # AES-GCM
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    decided_by: Mapped[str | None] = mapped_column(String(32), nullable=True)


class RewardTask(Base):
    """Nhiệm vụ thưởng giờ do phụ huynh giao cho trẻ (F1 CÓ THÌ TỐT)."""

    __tablename__ = "reward_tasks"
    __table_args__ = (CheckConstraint(f"status IN {REWARD_STATUSES}", name="ck_reward_status"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=lambda: new_id("task"))
    child_id: Mapped[str] = mapped_column(ForeignKey("children.id", ondelete="CASCADE"), index=True)
    title_enc: Mapped[str] = mapped_column(Text)  # AES-GCM
    reward_minutes: Mapped[int] = mapped_column(Integer, default=15, server_default="15")
    status: Mapped[str] = mapped_column(String(16), default="assigned", server_default="assigned")
    created_by: Mapped[str | None] = mapped_column(String(32), nullable=True)
    child_note_enc: Mapped[str | None] = mapped_column(Text, nullable=True)  # AES-GCM
    parent_note_enc: Mapped[str | None] = mapped_column(Text, nullable=True)  # AES-GCM
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    submitted_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class PendingCommand(Base):
    """Lệnh khẩn chờ giao cho thiết bị (giao qua WebSocket < 5s, dự phòng qua heartbeat)."""

    __tablename__ = "pending_commands"
    __table_args__ = (CheckConstraint(f"action IN {COMMAND_ACTIONS}", name="ck_cmd_action"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=lambda: new_id("cmd"))
    device_id: Mapped[str] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"), index=True)
    action: Mapped[str] = mapped_column(String(20))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    created_by: Mapped[str | None] = mapped_column(String(32), nullable=True)
    delivered_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class AuditLog(Base):
    """Nhật ký kiểm toán: ai, lúc nào, từ IP nào, giá trị cũ & mới (F4, NT5)."""

    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ts: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    actor_user_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    actor_label: Mapped[str] = mapped_column(String(80))
    ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    action: Mapped[str] = mapped_column(String(64))
    target_type: Mapped[str | None] = mapped_column(String(32), nullable=True)
    target_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    child_id: Mapped[str | None] = mapped_column(String(32), index=True, nullable=True)
    old_value: Mapped[str | None] = mapped_column(Text, nullable=True)
    new_value: Mapped[str | None] = mapped_column(Text, nullable=True)
    prev_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    entry_hash: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)


class WebSession(Base):
    """Phiên dashboard phía server (đăng xuất = thu hồi tại đây)."""

    __tablename__ = "web_sessions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    csrf_token: Mapped[str] = mapped_column(String(64))
    ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class DomainCategory(Base):
    """Bảng phân loại tên miền 6 nhóm (nạp từ server/seed/domain_categories.csv)."""

    __tablename__ = "domain_categories"
    __table_args__ = (UniqueConstraint("domain", name="uq_domain_categories_domain"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    domain: Mapped[str] = mapped_column(String(253), index=True)
    category: Mapped[str] = mapped_column(String(24), index=True)
    tag: Mapped[str] = mapped_column(String(24), default="")
    default_action_6_11: Mapped[str] = mapped_column(String(24))


class SystemMeta(Base):
    """Lưu trữ metadata nội bộ (vd. điểm neo audit hash chain sau khi dọn quá hạn)."""

    __tablename__ = "system_meta"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[str] = mapped_column(Text)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
