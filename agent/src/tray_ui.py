"""OGK-Agent Tray UI chạy trong phiên người dùng (User Session).

Thành viên 3 phụ trách. Tuân thủ:
- NT1 (Minh bạch): Luôn hiển thị biểu tượng ở khay hệ thống khi agent chạy và hiện
  thông báo khi khởi động; màn hình "Ứng dụng này ghi nhận gì về em?" bằng ngôn ngữ cấp 1.
- NT3 (Kênh phản hồi): Nút "Xin thêm giờ" và "Em nghĩ trang này bị chặn nhầm" + hiển thị
  phản hồi từ phụ huynh.
- NT4 (Giải thích rõ): Cửa sổ giải thích lý do, mã luật (policy_id) và người đặt luật khi bị chặn.
- NT5 (Minh bạch hai chiều): Màn hình "Hôm nay em đã dùng gì?" dùng cùng bộ dữ liệu với phụ huynh
  kèm nhật ký thay đổi luật (Audit Log).
- F5 (Chống lạm dụng): Gửi heartbeat xác nhận icon khay hệ thống đang hiển thị sang Windows Service;
  nếu không thể hiển thị icon -> báo Service tự dừng.
"""

from __future__ import annotations

import abc
import argparse
import json
import logging
import math
import os
from pathlib import Path
import signal
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import lru_cache
from typing import Any, Callable, Dict, List, Optional, Tuple

logger = logging.getLogger("ogk.tray_ui")

# Nội dung NT1 dành cho học sinh cấp 1 (đồng bộ với docs/PRIVACY.md Phần B)
CHILD_PRIVACY_TEXT = """Chào em! Ứng dụng OGK được cài đặt với sự đồng ý của ba mẹ để giúp em sử dụng máy tính AN TOÀN và ĐÚNG GIỜ.

1. Ứng dụng ghi nhận những gì?
   • Tên phần mềm em mở (ví dụ: phần mềm học tập, trò chơi) và em dùng trong bao lâu.
   • Tên trang web chính em ghé thăm (ví dụ: truonghoc.edu.vn), KHÔNG xem em đọc hay viết gì trên trang đó.
   • Các lần em bấm nút "Xin thêm giờ" hoặc "Em nghĩ trang này bị chặn nhầm".

2. Ứng dụng KHÔNG BAO GIỜ làm gì?
   • Không đọc tin nhắn, bài tập hay mật khẩu của em.
   • Không chụp ảnh màn hình hay ghi lại phím em bấm.
   • Không chạy lén lút: em luôn thấy biểu tượng của ứng dụng ở góc màn hình.

3. Quyền của em:
   • Em có thể mở màn hình "Hôm nay em đã dùng gì?" để xem lại thời gian dùng máy giống hệt như ba mẹ xem.
   • Em có thể xem ba mẹ đã thay đổi quy định gì và khi nào (Nhật ký thay đổi luật).
   • Các trang học tập của trường và Tổng đài Quốc gia Bảo vệ Trẻ em (111) luôn luôn mở để bảo vệ em.
"""

WARNING_THRESHOLDS_MIN: Tuple[int, ...] = (10, 5, 1)
GRACE_PERIOD_SEC: int = 60


@dataclass
class AgentStatus:
    """Trạng thái hiện tại lấy từ OGK-Agent Service qua IPC."""

    child_name: str = "Em"
    device_id: str = "dev_01"
    policy_id: str = "pol_v1"
    used_minutes: int = 0
    quota_minutes: int = 90
    remaining_minutes: int = 90
    in_grace_period: bool = False
    grace_seconds_left: int = 0
    is_locked: bool = False
    parent_paused: bool = False
    parent_pause_until: Optional[str] = None
    reward_bonus_minutes: int = 0
    online: bool = True
    app_group_usage: List[Dict[str, Any]] = field(default_factory=list)
    system_notifications: List[Dict[str, str]] = field(default_factory=list)
    pending_block_events: List[Dict[str, Any]] = field(default_factory=list)
    parent_responses: List[Dict[str, Any]] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AgentStatus":
        if "used_seconds" in data and "used_minutes" not in data:
            used = int(round(float(data.get("used_seconds", 0)) / 60.0))
            quota = int(round(float(data.get("quota_seconds", 5400)) / 60.0))
            rem_sec = float(data.get("remaining_seconds", max(0.0, quota * 60.0 - used * 60.0)))
            remaining = 0 if rem_sec <= 0 else int(math.ceil(rem_sec / 60.0))
        else:
            used = int(data.get("used_minutes", 0))
            quota = int(data.get("quota_minutes", 90))
            remaining = int(data.get("remaining_minutes", max(0, quota - used)))

        grace_sec = int(data.get("grace_seconds_left", data.get("grace_remaining_seconds", 0)))
        in_grace = bool(data.get("in_grace_period", grace_sec > 0))
        is_locked = bool(data.get("is_locked", data.get("should_lock", False)))

        pending_blocks = list(data.get("pending_block_events", []))
        system_notifications: List[Dict[str, str]] = []
        for notif in data.get("notifications", []):
            kind = str(notif.get("kind", ""))
            if kind in ("blocked_app", "blocked_domain"):
                if not data.get("pending_block_events"):
                    pending_blocks.append(
                        {
                            "type": kind,
                            "subject": str(notif.get("title", "Không rõ")).replace("Đã chặn ", ""),
                            "reason": str(notif.get("message", "Bị chặn theo chính sách gia đình")),
                            "policy_id": str(data.get("policy_id", "pol_v1")),
                        }
                    )
            else:
                system_notifications.append(
                    {
                        "kind": kind,
                        "title": str(notif.get("title", "OGK")),
                        "message": str(notif.get("message", "")),
                    }
                )

        return cls(
            child_name=str(data.get("child_name", "Em")),
            device_id=str(data.get("device_id", "dev_01")),
            policy_id=str(data.get("policy_id", "pol_v1")),
            used_minutes=used,
            quota_minutes=quota,
            remaining_minutes=remaining,
            in_grace_period=in_grace,
            grace_seconds_left=grace_sec,
            is_locked=is_locked,
            parent_paused=bool(data.get("parent_paused", False)),
            parent_pause_until=data.get("parent_pause_until"),
            reward_bonus_minutes=int(data.get("reward_bonus_minutes", 0)),
            online=bool(data.get("online", True)),
            app_group_usage=list(data.get("app_group_usage", [])),
            system_notifications=system_notifications,
            pending_block_events=pending_blocks,
            parent_responses=list(data.get("parent_responses", [])),
        )


@dataclass
class BlockNotice:
    """Thông tin giải thích khi ứng dụng hoặc tên miền bị chặn (NT4)."""

    subject: str
    block_type: str  # "blocked_app" | "blocked_domain"
    reason: str
    policy_id: str
    set_by: str = "Ba/Mẹ (Phụ huynh)"
    ts: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def format_child_message(self) -> str:
        kind_label = "Ứng dụng" if self.block_type == "blocked_app" else "Trang web"
        return (
            f"{kind_label} \"{self.subject}\" hiện đang tạm khóa.\n\n"
            f"• Lý do: {self.reason}\n"
            f"• Quy định áp dụng: {self.policy_id}\n"
            f"• Người đặt quy định: {self.set_by}\n\n"
            "Nếu em cần dùng cho việc học hoặc nghĩ rằng trang/ứng dụng này bị chặn nhầm, "
            "em có thể bấm nút gửi lời nhắn để ba mẹ xem xét nhé!"
        )


class QuotaWarningTracker:
    """Theo dõi và phát cảnh báo hạn mức 10, 5, 1 phút và khoảng ân hạn 60 giây."""

    def __init__(
        self,
        thresholds: Tuple[int, ...] = WARNING_THRESHOLDS_MIN,
        grace_period_sec: int = GRACE_PERIOD_SEC,
    ) -> None:
        self.thresholds = tuple(sorted(thresholds, reverse=True))
        self.grace_period_sec = grace_period_sec
        self._fired_thresholds: set[int] = set()
        self._grace_notified: bool = False

    def reset(self) -> None:
        """Đặt lại trạng thái cảnh báo (ví dụ khi sang ngày mới hoặc được cộng thêm giờ)."""
        self._fired_thresholds.clear()
        self._grace_notified = False

    def evaluate(self, status: AgentStatus) -> List[Dict[str, Any]]:
        """Trả về danh sách cảnh báo cần hiển thị ngay cho trẻ."""
        alerts: List[Dict[str, Any]] = []

        # Nếu phụ huynh vừa cộng thêm giờ vượt lên trên ngưỡng đã báo, mở lại ngưỡng đó
        for threshold in list(self._fired_thresholds):
            if status.remaining_minutes > threshold:
                self._fired_thresholds.discard(threshold)
        if not status.in_grace_period and status.remaining_minutes > 0:
            self._grace_notified = False

        if status.in_grace_period and not self._grace_notified:
            self._grace_notified = True
            secs = status.grace_seconds_left or self.grace_period_sec
            alerts.append(
                {
                    "kind": "grace_period",
                    "title": "Hết giờ — Khoảng ân hạn 60 giây",
                    "message": (
                        f"Đã hết thời gian sử dụng hôm nay. Em có {secs} giây "
                        "để lưu bài tập và đóng ứng dụng trước khi máy tạm khóa nhé!"
                    ),
                    "seconds_left": secs,
                }
            )
            return alerts

        if status.is_locked or status.parent_paused:
            return alerts

        # Chỉ phát ngưỡng nhỏ nhất phù hợp mà chưa phát để tránh spam 3 popup cùng lúc
        triggered = [
            t
            for t in self.thresholds
            if 0 < status.remaining_minutes <= t and t not in self._fired_thresholds
        ]
        if triggered:
            target = min(triggered)
            for t in self.thresholds:
                if t >= target:
                    self._fired_thresholds.add(t)
            alerts.append(
                {
                    "kind": "quota_warning",
                    "threshold_min": target,
                    "title": f"Nhắc nhở: Còn {status.remaining_minutes} phút",
                    "message": (
                        f"Em còn {status.remaining_minutes} phút sử dụng máy tính hôm nay. "
                        "Hãy chuẩn bị lưu bài học hoặc bấm 'Xin thêm giờ' nếu em đang làm bài nhé!"
                    ),
                }
            )
        return alerts


class BaseIPCClient(abc.ABC):
    """Giao diện trừu tượng cho kênh giao tiếp cục bộ giữa Tray UI và Agent Service."""

    @abc.abstractmethod
    def send_tray_heartbeat(self, icon_visible: bool) -> Dict[str, Any]:
        """Gửi heartbeat xác nhận biểu tượng khay hệ thống đang hiển thị (F5)."""

    @abc.abstractmethod
    def get_status(self) -> AgentStatus:
        """Lấy trạng thái thời gian còn lại, sự kiện chặn và phản hồi từ phụ huynh."""

    @abc.abstractmethod
    def submit_extra_time_request(self, minutes: int, reason: str) -> Dict[str, Any]:
        """Gửi yêu cầu 'Xin thêm giờ' (NT3)."""

    @abc.abstractmethod
    def submit_false_positive_report(self, subject: str, reason: str) -> Dict[str, Any]:
        """Gửi yêu cầu 'Em nghĩ trang này bị chặn nhầm' (NT3)."""

    @abc.abstractmethod
    def get_today_usage_and_audit(self) -> Dict[str, Any]:
        """Lấy dữ liệu 'Hôm nay em đã dùng gì?' và nhật ký thay đổi luật (NT5)."""

    @abc.abstractmethod
    def request_lawful_uninstall(
        self, parent_password: str, reason: str = "", totp_code: str = ""
    ) -> Dict[str, Any]:
        """Gửi yêu cầu gỡ cài đặt hợp pháp có xác thực mật khẩu phụ huynh (và mã TOTP nếu có)."""

    def get_rewards(self) -> Dict[str, Any]:
        """Lấy danh sách nhiệm vụ thưởng giờ của trẻ (F1 CÓ THÌ TỐT)."""
        return {"ok": True, "tasks": []}

    def submit_reward_done(self, task_id: str, note: str = "") -> Dict[str, Any]:
        """Báo hoàn thành nhiệm vụ thưởng giờ (F1 CÓ THÌ TỐT)."""
        return {"ok": False, "error": "Chưa hỗ trợ trên kênh IPC này."}

    def enroll_device(
        self,
        code: str,
        server_url: str = "",
        parent_password: str = "",
        totp_code: str = "",
    ) -> Dict[str, Any]:
        """Ghép đôi thiết bị trực tiếp từ UI bằng mã 8 ký tự (không cần terminal)."""
        return {"ok": False, "error": "Chưa hỗ trợ trên kênh IPC này."}


class LocalHttpIPCClient(BaseIPCClient):
    """Kênh IPC cục bộ qua http://127.0.0.1:52111 kèm X-OGK-Token (khớp agent/src/service.py)."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:52111",
        local_token: str = "",
        timeout_sec: float = 3.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.local_token = local_token
        self.timeout_sec = timeout_sec
        # Bỏ qua system HTTP proxy (vd. 127.0.0.1:8888) khi giao tiếp IPC loopback
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def _request(
        self, method: str, path: str, payload: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        url = f"{self.base_url}{path}"
        headers = {"Accept": "application/json"}
        if self.local_token:
            headers["X-OGK-Token"] = self.local_token

        data: Optional[bytes] = None
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"

        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with self._opener.open(req, timeout=self.timeout_sec) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw else {"ok": True}
        except urllib.error.HTTPError as exc:
            try:
                raw = exc.read().decode("utf-8")
                parsed = json.loads(raw) if raw else {}
                if isinstance(parsed, dict):
                    parsed.setdefault("ok", False)
                    parsed.setdefault("error", str(exc))
                    return parsed
            except (ValueError, OSError):
                pass
            logger.warning("IPC request %s %s failed with HTTP %s", method, path, exc.code)
            return {"ok": False, "error": str(exc)}
        except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
            logger.warning("IPC request %s %s failed: %s", method, path, exc)
            return {"ok": False, "error": str(exc)}

    def send_tray_heartbeat(
        self,
        icon_visible: bool,
        idle_seconds: Optional[float] = None,
        foreground_app: Optional[str] = None,
        foreground_exe: Optional[str] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "icon_visible": bool(icon_visible),
            "ts": datetime.now(timezone.utc).isoformat(),
        }
        if idle_seconds is not None:
            payload["idle_seconds"] = max(0.0, float(idle_seconds))
        if foreground_app:
            payload["foreground_app"] = foreground_app
        if foreground_exe:
            payload["foreground_exe"] = foreground_exe
        return self._request("POST", "/ipc/tray-heartbeat", payload)

    def get_status(self, peek: bool = False) -> AgentStatus:
        path = "/ipc/status?peek=1" if peek else "/ipc/status"
        res = self._request("GET", path)
        if res.get("ok") is False:
            return AgentStatus(online=False, used_minutes=0, quota_minutes=0, remaining_minutes=0)
        return AgentStatus.from_dict(res)

    def submit_extra_time_request(self, minutes: int, reason: str) -> Dict[str, Any]:
        return self._request(
            "POST",
            "/ipc/requests/extra-time",
            {
                "type": "unlock_request",
                "requested_minutes": int(minutes),
                "reason": reason.strip(),
                "ts": datetime.now(timezone.utc).isoformat(),
            },
        )

    def submit_false_positive_report(self, subject: str, reason: str) -> Dict[str, Any]:
        return self._request(
            "POST",
            "/ipc/requests/false-positive",
            {
                "type": "false_positive_report",
                "subject": subject.strip().lower(),
                "reason": reason.strip(),
                "ts": datetime.now(timezone.utc).isoformat(),
            },
        )

    def get_today_usage_and_audit(self) -> Dict[str, Any]:
        return self._request("GET", "/ipc/transparency")

    def request_lawful_uninstall(
        self, parent_password: str, reason: str = "", totp_code: str = ""
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "parent_password": parent_password,
            "reason": reason.strip(),
            "ts": datetime.now(timezone.utc).isoformat(),
        }
        if totp_code.strip():
            payload["totp_code"] = totp_code.strip()
        return self._request("POST", "/ipc/uninstall", payload)

    def get_rewards(self) -> Dict[str, Any]:
        return self._request("GET", "/ipc/rewards")

    def submit_reward_done(self, task_id: str, note: str = "") -> Dict[str, Any]:
        return self._request(
            "POST",
            "/ipc/rewards/submit",
            {"task_id": task_id.strip(), "note": note.strip()},
        )

    def enroll_device(
        self,
        code: str,
        server_url: str = "",
        parent_password: str = "",
        totp_code: str = "",
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "code": code.strip().upper(),
            "server_url": server_url.strip(),
        }
        if parent_password:
            payload["parent_password"] = parent_password
        if totp_code.strip():
            payload["totp_code"] = totp_code.strip()
        return self._request("POST", "/ipc/enroll", payload)


class MockIPCClient(BaseIPCClient):
    """IPC giả lập phục vụ chạy thử độc lập, demo UI và unit test khi chưa có Service."""

    def __init__(self, initial_status: Optional[AgentStatus] = None) -> None:
        self.status = initial_status or AgentStatus(
            child_name="Bé Minh",
            device_id="dev_demo_01",
            policy_id="pol_v3",
            used_minutes=45,
            quota_minutes=90,
            remaining_minutes=45,
        )
        self.heartbeats: List[Dict[str, Any]] = []
        self.submitted_requests: List[Dict[str, Any]] = []
        self.uninstall_events: List[Dict[str, Any]] = []
        self.service_stopped_due_to_missing_icon: bool = False
        self._demo_parent_password = os.environ.get("OGK_DEMO_PARENT_PW", "ParentPass123!")

    def send_tray_heartbeat(self, icon_visible: bool) -> Dict[str, Any]:
        record = {
            "icon_visible": bool(icon_visible),
            "ts": datetime.now(timezone.utc).isoformat(),
        }
        self.heartbeats.append(record)
        if not icon_visible:
            # Mô phỏng quy tắc F5: Service tự dừng nếu Tray UI không hiển thị được icon
            self.service_stopped_due_to_missing_icon = True
            return {"ok": True, "service_action": "STOP_SERVICE_ANTI_ABUSE"}
        return {"ok": True, "service_action": "CONTINUE"}

    def get_status(self, peek: bool = False) -> AgentStatus:
        return self.status

    def submit_extra_time_request(self, minutes: int, reason: str) -> Dict[str, Any]:
        req = {
            "id": f"req_{len(self.submitted_requests) + 1}",
            "kind": "extra_time",
            "requested_minutes": int(minutes),
            "reason": reason.strip(),
            "status": "pending",
            "ts": datetime.now(timezone.utc).isoformat(),
        }
        self.submitted_requests.append(req)
        return {"ok": True, "request": req}

    def submit_false_positive_report(self, subject: str, reason: str) -> Dict[str, Any]:
        req = {
            "id": f"req_{len(self.submitted_requests) + 1}",
            "kind": "false_positive",
            "subject": subject.strip().lower(),
            "reason": reason.strip(),
            "status": "pending",
            "ts": datetime.now(timezone.utc).isoformat(),
        }
        self.submitted_requests.append(req)
        return {"ok": True, "request": req}

    def get_today_usage_and_audit(self) -> Dict[str, Any]:
        return {
            "ok": True,
            "child_name": self.status.child_name,
            "used_minutes": self.status.used_minutes,
            "quota_minutes": self.status.quota_minutes,
            "remaining_minutes": self.status.remaining_minutes,
            "app_group_usage": self.status.app_group_usage or [
                {"group_id": "study", "label": "Học tập", "used_minutes": 20, "limit_minutes": None},
                {"group_id": "games", "label": "Trò chơi", "used_minutes": 15, "limit_minutes": 45},
            ],
            "top_apps": [
                {"subject": "msedge.exe", "minutes": 25},
                {"subject": "scratch.exe", "minutes": 15},
                {"subject": "winword.exe", "minutes": 5},
            ],
            "top_domains": [
                {"subject": "khanacademy.org", "count": 12},
                {"subject": "olm.vn", "count": 8},
                {"subject": "wikipedia.org", "count": 5},
            ],
            "blocked_count": 2,
            "audit_logs": [
                {
                    "ts": "2026-12-05T08:00:00Z",
                    "actor": "Ba/Mẹ (parent)",
                    "action": "Cập nhật hạn mức ngày thường: 60 phút → 90 phút",
                },
                {
                    "ts": "2026-12-04T19:15:00Z",
                    "actor": "Ba/Mẹ (parent)",
                    "action": "Bật SafeSearch và bảo vệ danh sách 111.gov.vn",
                },
            ],
        }

    def request_lawful_uninstall(
        self, parent_password: str, reason: str = "", totp_code: str = ""
    ) -> Dict[str, Any]:
        if parent_password != self._demo_parent_password:
            return {"ok": False, "error": "Mật khẩu phụ huynh không đúng."}
        event = {
            "type": "lawful_uninstall_authorized",
            "reason": reason.strip(),
            "ts": datetime.now(timezone.utc).isoformat(),
        }
        self.uninstall_events.append(event)
        return {"ok": True, "event": event}

    def get_rewards(self) -> Dict[str, Any]:
        return {
            "ok": True,
            "tasks": [
                {
                    "id": "task_demo_1",
                    "title": "Hoàn thành 5 bài Toán trên OLM",
                    "reward_minutes": 15,
                    "status": "assigned",
                }
            ],
        }

    def submit_reward_done(self, task_id: str, note: str = "") -> Dict[str, Any]:
        req = {
            "id": task_id,
            "kind": "reward_submit",
            "note": note.strip(),
            "status": "submitted",
            "ts": datetime.now(timezone.utc).isoformat(),
        }
        self.submitted_requests.append(req)
        return {"ok": True, "task": req}

    def enroll_device(
        self,
        code: str,
        server_url: str = "",
        parent_password: str = "",
        totp_code: str = "",
    ) -> Dict[str, Any]:
        cleaned = code.strip().upper()
        if len(cleaned) != 8 or not cleaned.isalnum():
            return {"ok": False, "error": "Mã ghép đôi phải gồm đúng 8 ký tự chữ hoặc số."}
        self.status.device_id = f"dev_{cleaned[:4].lower()}"
        return {"ok": True, "device_id": self.status.device_id, "child_id": "child_demo"}


def create_tray_icon_image(size: int = 64) -> Any:
    """Tạo ảnh biểu tượng khiên xanh thân thiện bằng Pillow (không cần file .ico ngoài)."""
    from PIL import Image, ImageDraw

    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    # Vẽ nền tròn xanh lá/xanh dương thân thiện
    draw.ellipse((4, 4, size - 4, size - 4), fill=(37, 99, 235, 255), outline=(255, 255, 255, 255), width=3)
    # Vẽ biểu tượng khiên trắng ở giữa
    shield = [
        (size * 0.50, size * 0.20),
        (size * 0.76, size * 0.30),
        (size * 0.72, size * 0.62),
        (size * 0.50, size * 0.80),
        (size * 0.28, size * 0.62),
        (size * 0.24, size * 0.30),
    ]
    draw.polygon(shield, fill=(255, 255, 255, 255))
    return img


class OGKTrayApp:
    """Ứng dụng Tray UI chính chạy trong User Session."""

    def __init__(
        self,
        ipc_client: BaseIPCClient,
        poll_interval_sec: float = 5.0,
        heartbeat_interval_sec: float = 15.0,
        notifier: Optional[Callable[[str, str], None]] = None,
        block_dialog_handler: Optional[Callable[[BlockNotice], None]] = None,
        block_dialog_cooldown_sec: float = 30.0,
    ) -> None:
        self.ipc = ipc_client
        self.poll_interval_sec = poll_interval_sec
        self.heartbeat_interval_sec = heartbeat_interval_sec
        self.warning_tracker = QuotaWarningTracker()
        self._custom_notifier = notifier
        self._block_dialog_handler = block_dialog_handler
        self._block_dialog_cooldown_sec = max(0.0, float(block_dialog_cooldown_sec))
        self._last_block_dialog_at: Dict[Tuple[str, str], float] = {}
        self._block_dialog_lock = threading.Lock()
        self._tk_dialog_lock = threading.Lock()  # Đảm bảo không mở 2 tk.Tk() đồng thời trên Windows
        self._stop_event = threading.Event()
        self._icon: Any = None
        self.icon_visible: bool = False
        self.last_status: AgentStatus = AgentStatus()
        self.notifications_log: List[Tuple[str, str]] = []

    def _maybe_show_block_dialog(self, notice: BlockNotice) -> bool:
        """Mở cửa sổ giải thích lý do chặn NT4 (chống mở chồng/spam cùng 1 đối tượng)."""
        key = (notice.block_type, notice.subject.strip().lower())
        now = time.monotonic()
        last = self._last_block_dialog_at.get(key)
        if last is not None and (now - last) < self._block_dialog_cooldown_sec:
            return False

        if self._block_dialog_handler is not None:
            self._last_block_dialog_at[key] = now
            self._block_dialog_handler(notice)
            return True

        # Chỉ tự bật hộp thoại Tkinter khi đang chạy thật với khay hệ thống (tránh treo unit test)
        if self._icon is None:
            return False
        if not self._block_dialog_lock.acquire(blocking=False):
            return False

        self._last_block_dialog_at[key] = now

        def _worker() -> None:
            try:
                self.show_block_explanation_dialog(notice)
            except Exception as exc:  # pragma: no cover - phụ thuộc GUI OS
                logger.debug("Không mở được cửa sổ giải thích NT4: %s", exc)
            finally:
                self._block_dialog_lock.release()

        threading.Thread(target=_worker, daemon=True).start()
        return True

    def notify(self, title: str, message: str) -> None:
        """Gửi thông báo tới trẻ qua khay hệ thống hoặc callback kiểm thử."""
        self.notifications_log.append((title, message))
        if self._custom_notifier is not None:
            self._custom_notifier(title, message)
            return
        if self._icon is not None:
            try:
                self._icon.notify(message, title)
                return
            except Exception as exc:  # pragma: no cover - phụ thuộc OS shell
                logger.debug("Tray notify fallback: %s", exc)
        logger.info("[OGK Notify] %s: %s", title, message)

    def send_startup_transparency_notice(self) -> None:
        """Thông báo bắt buộc khi khởi động theo nguyên tắc NT1."""
        self.notify(
            "OGK đang hoạt động (Minh bạch)",
            "Ứng dụng OGK đang chạy để đồng hành cùng em dùng máy tính an toàn và đúng giờ. "
            "Nhấp vào biểu tượng ở góc màn hình để xem thời gian còn lại nhé!",
        )

    def send_heartbeat_once(self) -> Dict[str, Any]:
        """Gửi 1 nhịp heartbeat sang Service để xác nhận icon đang hiển thị (F5) và báo foreground app (Session 1+)."""
        if isinstance(self.ipc, LocalHttpIPCClient) and self.icon_visible:
            fg_name, fg_exe = _get_user_foreground_app()
            return self.ipc.send_tray_heartbeat(
                icon_visible=self.icon_visible,
                idle_seconds=_get_user_idle_seconds(),
                foreground_app=fg_name,
                foreground_exe=fg_exe,
            )
        return self.ipc.send_tray_heartbeat(icon_visible=self.icon_visible)

    def poll_once(self) -> List[Dict[str, Any]]:
        """Đồng bộ 1 lần với Agent Service: cập nhật quota, cảnh báo, sự kiện chặn và phản hồi."""
        status = self.ipc.get_status()
        if not status.online and status.quota_minutes == 0 and self.last_status.quota_minutes > 0:
            # Mất kết nối IPC tạm thời: giữ số phút cũ nhưng đánh dấu ngoại tuyến thay vì hiện 90/90 giả
            self.last_status.online = False
        else:
            self.last_status = status
        emitted: List[Dict[str, Any]] = []

        # 1. Cảnh báo 10/5/1 phút & ân hạn 60s
        for alert in self.warning_tracker.evaluate(status):
            self.notify(alert["title"], alert["message"])
            emitted.append(alert)

        # 2. Giải thích lý do chặn (NT4)
        for raw_block in status.pending_block_events:
            notice = BlockNotice(
                subject=str(raw_block.get("subject", "Không rõ")),
                block_type=str(raw_block.get("type", "blocked_domain")),
                reason=str(raw_block.get("reason", "Thuộc nhóm nội dung tạm khóa theo quy định gia đình")),
                policy_id=str(raw_block.get("policy_id", status.policy_id)),
                set_by=str(raw_block.get("set_by", "Ba/Mẹ (Phụ huynh)")),
            )
            self.notify("OGK — Giải thích lý do tạm khóa", notice.format_child_message())
            self._maybe_show_block_dialog(notice)
            emitted.append({"kind": "block_explanation", "notice": notice})

        # 3. Phản hồi của phụ huynh cho yêu cầu của trẻ (NT3)
        for resp in status.parent_responses:
            decision = "đã đồng ý" if resp.get("approved") else "chưa thể đồng ý"
            note = resp.get("note", "")
            msg = f"Ba/Mẹ {decision} với yêu cầu của em."
            if note:
                msg += f" Lời nhắn: {note}"
            self.notify("Phản hồi từ Ba/Mẹ", msg)
            emitted.append({"kind": "parent_response", "response": resp})

        # 4. Thông báo hệ thống khác (cảnh báo nhóm ứng dụng, chống đổi DNS/giờ)
        for notif in status.system_notifications:
            if notif.get("kind") == "quota_warning" and "máy sẽ tự khóa" in notif.get("message", "").lower():
                continue  # Đã xử lý bởi QuotaWarningTracker
            self.notify(notif.get("title", "OGK"), notif.get("message", ""))
            emitted.append({"kind": notif.get("kind", "system"), "notification": notif})

        return emitted

    # --- Các hộp thoại Tkinter chạy trên luồng giao diện ---

    def _run_tk_dialog(self, builder: Callable[[Any], None]) -> None:  # pragma: no cover - GUI
        import tkinter as tk

        # Tuần tự hóa hộp thoại Tkinter (Tk không an toàn khi mở nhiều tk.Tk() song song từ thread khác nhau)
        with self._tk_dialog_lock:
            root = tk.Tk()
            root.withdraw()
            try:
                builder(root)
                root.mainloop()
            finally:
                try:
                    root.destroy()
                except Exception:
                    pass

    def open_privacy_window(self) -> None:  # pragma: no cover - GUI
        """Màn hình 'Ứng dụng này ghi nhận gì về em?' (NT1)."""
        import tkinter as tk
        from tkinter import scrolledtext

        def build(root: Any) -> None:
            win = tk.Toplevel(root)
            win.title("OGK — Ứng dụng này ghi nhận gì về em?")
            win.geometry("560x420")
            txt = scrolledtext.ScrolledText(win, wrap=tk.WORD, font=("Segoe UI", 10), padx=12, pady=12)
            txt.insert(tk.END, CHILD_PRIVACY_TEXT)
            txt.configure(state=tk.DISABLED)
            txt.pack(fill=tk.BOTH, expand=True)
            tk.Button(win, text="Em đã hiểu", command=root.quit, padx=16, pady=6).pack(pady=8)
            win.protocol("WM_DELETE_WINDOW", root.quit)

        self._run_tk_dialog(build)

    def open_today_usage_window(self) -> None:  # pragma: no cover - GUI
        """Màn hình 'Hôm nay em đã dùng gì?' + Nhật ký thay đổi luật (NT5)."""
        import tkinter as tk
        from tkinter import scrolledtext

        data = self.ipc.get_today_usage_and_audit()
        if data.get("ok") is False:
            content = (
                "Hiện chưa kết nối được tới dịch vụ OGK-Agent để tải dữ liệu hôm nay.\n"
                f"Chi tiết: {data.get('error', 'Không có phản hồi IPC')}"
            )
        else:
            lines = [
                f"Xin chào {data.get('child_name', 'Em')}!",
                f"Thời gian hôm nay: đã dùng {data.get('used_minutes', 0)} / {data.get('quota_minutes', 0)} phút "
                f"(còn {data.get('remaining_minutes', 0)} phút).",
                f"Số lần bị chặn hôm nay: {data.get('blocked_count', 0)}",
            ]
            groups = data.get("app_group_usage", [])
            if groups:
                lines.append("")
                lines.append("--- Ngân sách theo nhóm ứng dụng (F1) ---")
                for grp in groups:
                    lim = grp.get("limit_minutes")
                    lim_txt = "Không giới hạn" if lim is None else f"{lim} phút"
                    lines.append(f"  • {grp.get('label', grp.get('group_id'))}: {grp.get('used_minutes', 0)} / {lim_txt}")
            lines.extend(["", "--- Ứng dụng em đã mở ---"])
            for app in data.get("top_apps", []):
                lines.append(f"  • {app['subject']}: {app['minutes']} phút")
            lines.append("")
            lines.append("--- Trang web chính em đã ghé thăm (chỉ tên miền cấp 2) ---")
            for dom in data.get("top_domains", []):
                lines.append(f"  • {dom['subject']}: {dom['count']} lượt")
            lines.append("")
            lines.append("--- Nhật ký thay đổi quy định của Ba/Mẹ (NT5) ---")
            for entry in data.get("audit_logs", []):
                lines.append(f"  • [{entry.get('ts', '')}] {entry.get('actor', '')}: {entry.get('action', '')}")
            content = "\n".join(lines)

        def build(root: Any) -> None:
            win = tk.Toplevel(root)
            win.title("OGK — Hôm nay em đã dùng gì?")
            win.geometry("580x460")
            txt = scrolledtext.ScrolledText(win, wrap=tk.WORD, font=("Segoe UI", 10), padx=12, pady=12)
            txt.insert(tk.END, content)
            txt.configure(state=tk.DISABLED)
            txt.pack(fill=tk.BOTH, expand=True)
            tk.Button(win, text="Đóng", command=root.quit, padx=16, pady=6).pack(pady=8)
            win.protocol("WM_DELETE_WINDOW", root.quit)

        self._run_tk_dialog(build)

    def open_rewards_window(self) -> None:  # pragma: no cover - GUI
        """Cửa sổ nhiệm vụ thưởng giờ cho trẻ (F1 CÓ THÌ TỐT)."""
        import tkinter as tk
        from tkinter import messagebox

        data = self.ipc.get_rewards()
        fetch_error = data.get("error") if data.get("ok") is False else None
        tasks = data.get("tasks", [])
        status_vi = {
            "assigned": "Chưa làm",
            "submitted": "Chờ Ba/Mẹ duyệt",
            "approved": "Đã duyệt",
            "rejected": "Chưa đạt",
        }

        def build(root: Any) -> None:
            win = tk.Toplevel(root)
            win.title("OGK — Nhiệm vụ thưởng giờ của em")
            win.geometry("520x380")
            tk.Label(win, text="Hoàn thành nhiệm vụ để nhận thêm giờ chơi nhé!", font=("Segoe UI", 10, "bold")).pack(pady=(12, 6))
            if fetch_error:
                tk.Label(win, text=f"Không tải được danh sách nhiệm vụ: {fetch_error}", fg="#dc2626", wraplength=480).pack(pady=12)
            elif not tasks:
                tk.Label(win, text="Hiện chưa có nhiệm vụ nào.").pack(pady=16)
            for t in tasks:
                row = tk.Frame(win, bd=1, relief=tk.GROOVE, padx=8, pady=6)
                row.pack(fill=tk.X, padx=12, pady=4)
                st_label = status_vi.get(str(t.get("status", "")), str(t.get("status", "")))
                tk.Label(
                    row,
                    text=f"{t.get('title', '')} (+{t.get('reward_minutes', 0)} phút) [{st_label}]",
                    anchor="w",
                ).pack(side=tk.LEFT, fill=tk.X, expand=True)
                if t.get("status") == "assigned":
                    tid = str(t.get("id", ""))

                    def _mark(task_id: str = tid) -> None:
                        res = self.ipc.submit_reward_done(task_id, "Con đã làm xong ạ!")
                        if res.get("ok"):
                            messagebox.showinfo("Đã gửi", "Đã báo Ba/Mẹ duyệt nhiệm vụ!", parent=win)
                            root.quit()
                        else:
                            messagebox.showwarning("Lỗi", str(res.get("error", "Không gửi được")), parent=win)

                    tk.Button(row, text="Đã xong!", command=_mark, bg="#16a34a", fg="white", padx=10).pack(side=tk.RIGHT)
            tk.Button(win, text="Đóng", command=root.quit, padx=14, pady=5).pack(pady=10)
            win.protocol("WM_DELETE_WINDOW", root.quit)

        self._run_tk_dialog(build)

    def open_extra_time_dialog(self) -> None:  # pragma: no cover - GUI
        """Cửa sổ 'Xin thêm giờ' (NT3)."""
        import tkinter as tk
        from tkinter import messagebox

        def build(root: Any) -> None:
            win = tk.Toplevel(root)
            win.title("OGK — Xin thêm giờ")
            win.geometry("420x240")
            tk.Label(win, text="Em muốn xin thêm bao nhiêu phút?", font=("Segoe UI", 10, "bold")).pack(pady=(12, 4))
            minutes_var = tk.IntVar(value=15)
            frame = tk.Frame(win)
            frame.pack()
            for mins in (15, 30, 45):
                tk.Radiobutton(frame, text=f"+{mins} phút", variable=minutes_var, value=mins).pack(side=tk.LEFT, padx=8)

            tk.Label(win, text="Lý do gửi Ba/Mẹ:").pack(pady=(10, 4))
            reason_entry = tk.Entry(win, width=48)
            reason_entry.insert(0, "Em đang làm nốt bài tập trên lớp")
            reason_entry.pack(padx=12)

            def submit() -> None:
                res = self.ipc.submit_extra_time_request(minutes_var.get(), reason_entry.get())
                if res.get("ok"):
                    messagebox.showinfo("Đã gửi", "Yêu cầu xin thêm giờ đã được gửi tới Ba/Mẹ!", parent=win)
                    root.quit()
                else:
                    messagebox.showwarning("Chưa gửi được", f"Lỗi: {res.get('error', 'Không kết nối được')}", parent=win)

            tk.Button(win, text="Gửi Ba/Mẹ", command=submit, bg="#2563eb", fg="white", padx=16, pady=6).pack(pady=14)
            win.protocol("WM_DELETE_WINDOW", root.quit)

        self._run_tk_dialog(build)

    def open_false_positive_dialog(self, default_subject: str = "") -> None:  # pragma: no cover - GUI
        """Cửa sổ 'Em nghĩ trang này bị chặn nhầm' (NT3)."""
        import tkinter as tk
        from tkinter import messagebox

        def build(root: Any) -> None:
            win = tk.Toplevel(root)
            win.title("OGK — Em nghĩ trang này bị chặn nhầm")
            win.geometry("440x240")
            tk.Label(win, text="Tên trang web hoặc ứng dụng bị chặn nhầm:").pack(pady=(12, 4))
            subject_entry = tk.Entry(win, width=48)
            subject_entry.insert(0, default_subject)
            subject_entry.pack(padx=12)

            tk.Label(win, text="Em dùng trang/ứng dụng này để làm gì?").pack(pady=(10, 4))
            reason_entry = tk.Entry(win, width=48)
            reason_entry.insert(0, "Trang học tập của thầy cô giao")
            reason_entry.pack(padx=12)

            def submit() -> None:
                subj = subject_entry.get().strip()
                if not subj:
                    messagebox.showwarning("Thiếu thông tin", "Em hãy nhập tên trang web hoặc ứng dụng nhé.", parent=win)
                    return
                res = self.ipc.submit_false_positive_report(subj, reason_entry.get())
                if res.get("ok"):
                    messagebox.showinfo("Đã gửi", "Báo cáo chặn nhầm đã gửi tới Ba/Mẹ xem xét!", parent=win)
                    root.quit()
                else:
                    messagebox.showwarning("Chưa gửi được", f"Lỗi: {res.get('error', 'Không kết nối được')}", parent=win)

            tk.Button(win, text="Gửi báo cáo", command=submit, bg="#2563eb", fg="white", padx=16, pady=6).pack(pady=14)
            win.protocol("WM_DELETE_WINDOW", root.quit)

        self._run_tk_dialog(build)

    def open_lawful_uninstall_dialog(self) -> None:  # pragma: no cover - GUI
        """Luồng gỡ cài đặt hợp pháp có xác thực mật khẩu phụ huynh (và mã TOTP nếu có)."""
        import tkinter as tk
        from tkinter import messagebox

        def build(root: Any) -> None:
            win = tk.Toplevel(root)
            win.title("OGK — Gỡ cài đặt hợp pháp (Phụ huynh)")
            win.geometry("430x270")
            tk.Label(win, text="Nhập mật khẩu Phụ huynh để xác nhận gỡ cài đặt:", font=("Segoe UI", 10, "bold")).pack(
                pady=(14, 6)
            )
            pw_entry = tk.Entry(win, show="*", width=40)
            pw_entry.pack(padx=12)
            tk.Label(win, text="Mã 2FA TOTP (nếu phụ huynh đang bật 2FA):").pack(pady=(8, 2))
            totp_entry = tk.Entry(win, width=20)
            totp_entry.pack(padx=12)
            tk.Label(win, text="Lý do gỡ (ghi vào nhật ký):").pack(pady=(8, 4))
            reason_entry = tk.Entry(win, width=40)
            reason_entry.pack(padx=12)

            def submit() -> None:
                if isinstance(self.ipc, LocalHttpIPCClient):
                    res = self.ipc.request_lawful_uninstall(
                        pw_entry.get(), reason_entry.get(), totp_code=totp_entry.get()
                    )
                else:
                    res = self.ipc.request_lawful_uninstall(pw_entry.get(), reason_entry.get())
                if res.get("ok"):
                    messagebox.showinfo(
                        "Xác thực thành công",
                        "Đã ghi nhận sự kiện gỡ cài đặt hợp pháp. Phụ huynh có thể gỡ ứng dụng bằng quyền Admin.",
                        parent=win,
                    )
                    root.quit()
                else:
                    messagebox.showerror("Từ chối", res.get("error", "Mật khẩu không hợp lệ."), parent=win)

            tk.Button(win, text="Xác nhận", command=submit, padx=16, pady=6).pack(pady=12)
            win.protocol("WM_DELETE_WINDOW", root.quit)

        self._run_tk_dialog(build)

    def show_block_explanation_dialog(self, notice: BlockNotice) -> None:  # pragma: no cover - GUI
        """Cửa sổ giải thích rõ lý do chặn (NT4) kèm nút báo chặn nhầm (NT3)."""
        import tkinter as tk

        def build(root: Any) -> None:
            win = tk.Toplevel(root)
            win.title("OGK — Thông báo tạm khóa")
            win.geometry("480x280")
            tk.Label(
                win,
                text=notice.format_child_message(),
                justify=tk.LEFT,
                wraplength=440,
                font=("Segoe UI", 10),
                padx=16,
                pady=14,
            ).pack(fill=tk.BOTH, expand=True)
            btn_frame = tk.Frame(win)
            btn_frame.pack(pady=10)
            def _report_false_positive() -> None:
                root.quit()
                threading.Thread(
                    target=self.open_false_positive_dialog,
                    args=(notice.subject,),
                    daemon=True,
                ).start()

            tk.Button(
                btn_frame,
                text="Em nghĩ trang này bị chặn nhầm",
                command=_report_false_positive,
                bg="#f59e0b",
                fg="black",
                padx=12,
                pady=5,
            ).pack(side=tk.LEFT, padx=8)
            tk.Button(btn_frame, text="Đã hiểu", command=root.quit, padx=14, pady=5).pack(side=tk.LEFT, padx=8)
            win.protocol("WM_DELETE_WINDOW", root.quit)

        self._run_tk_dialog(build)

    def _background_loop(self) -> None:
        last_hb = 0.0
        while not self._stop_event.is_set():
            try:
                now = time.monotonic()
                if now - last_hb >= self.heartbeat_interval_sec:
                    self.send_heartbeat_once()
                    last_hb = now
                self.poll_once()
            except Exception as exc:
                logger.warning("Vòng lặp nền Tray UI gặp lỗi tạm thời: %s", exc)
            self._stop_event.wait(self.poll_interval_sec)

    def run(self) -> None:  # pragma: no cover - GUI event loop
        """Khởi chạy biểu tượng khay hệ thống (bắt buộc hiển thị theo NT1 & F5)."""
        try:
            import pystray
            from pystray import Menu, MenuItem
        except ImportError as exc:
            # Không thể hiển thị icon -> báo Service tự dừng theo F5
            self.icon_visible = False
            self.send_heartbeat_once()
            raise RuntimeError("Thiếu thư viện pystray/Pillow để hiển thị khay hệ thống.") from exc

        def _format_local_pause(raw_iso: Optional[str]) -> str:
            if not raw_iso:
                return "2h"
            try:
                text = raw_iso[:-1] + "+00:00" if raw_iso.endswith("Z") else raw_iso
                return datetime.fromisoformat(text).astimezone().strftime("%H:%M")
            except ValueError:
                return raw_iso

        def status_label(_: Any) -> str:
            if self.last_status.parent_paused:
                return f"Ba/Mẹ đang tạm nghỉ kiểm soát (đến {_format_local_pause(self.last_status.parent_pause_until)})"
            if not self.last_status.online:
                return f"Đang kết nối lại... ({self.last_status.remaining_minutes}/{self.last_status.quota_minutes} phút)"
            return f"Còn lại hôm nay: {self.last_status.remaining_minutes}/{self.last_status.quota_minutes} phút"

        child_app_proc: List[Optional[subprocess.Popen[Any]]] = [None]

        def open_main_app(icon: Any, item: Any) -> None:
            cur = child_app_proc[0]
            if cur is not None and cur.poll() is None:
                return
            script_path = Path(__file__).resolve().with_name("child_app.py")
            cmd = [sys.executable, str(script_path), "--peek"]
            if isinstance(self.ipc, MockIPCClient):
                cmd.append("--demo")
            try:
                child_app_proc[0] = subprocess.Popen(cmd)
            except Exception as exc:
                logger.warning("Không mở được OGK Child App: %s", exc)

        menu = Menu(
            MenuItem("Mở ứng dụng OGK (Màn hình chính)", open_main_app, default=True),
            MenuItem(status_label, None, enabled=False),
            Menu.SEPARATOR,
            MenuItem("Hôm nay em đã dùng gì? (NT5)", lambda icon, item: threading.Thread(target=self.open_today_usage_window, daemon=True).start()),
            MenuItem("Nhiệm vụ thưởng giờ (F1)", lambda icon, item: threading.Thread(target=self.open_rewards_window, daemon=True).start()),
            MenuItem("Ứng dụng này ghi nhận gì về em? (NT1)", lambda icon, item: threading.Thread(target=self.open_privacy_window, daemon=True).start()),
            Menu.SEPARATOR,
            MenuItem("Xin thêm giờ (NT3)", lambda icon, item: threading.Thread(target=self.open_extra_time_dialog, daemon=True).start()),
            MenuItem("Em nghĩ trang này bị chặn nhầm (NT3)", lambda icon, item: threading.Thread(target=self.open_false_positive_dialog, daemon=True).start()),
            Menu.SEPARATOR,
            MenuItem("Gỡ cài đặt hợp pháp (Phụ huynh)", lambda icon, item: threading.Thread(target=self.open_lawful_uninstall_dialog, daemon=True).start()),
        )

        image = create_tray_icon_image()
        self._icon = pystray.Icon("OGK-Agent", image, "OGK — Đồng hành cùng em dùng máy an toàn", menu)

        def setup(icon: Any) -> None:
            if self._stop_event.is_set():
                try:
                    icon.stop()
                except Exception:
                    pass
                return
            icon.visible = True
            self.icon_visible = True
            self.send_heartbeat_once()
            self.send_startup_transparency_notice()
            threading.Thread(target=self._background_loop, daemon=True).start()

        prev_handlers: Dict[int, Any] = {}
        is_main_thread = threading.current_thread() is threading.main_thread()
        if is_main_thread:
            def _handle_stop_sig(_signum: int, _frame: Any) -> None:
                self._stop_event.set()
                if self._icon is not None:
                    try:
                        self._icon.stop()
                    except Exception:
                        pass

            for sig_name in ("SIGINT", "SIGTERM", "SIGBREAK"):
                sig = getattr(signal, sig_name, None)
                if sig is not None:
                    try:
                        prev_handlers[sig] = signal.getsignal(sig)
                        signal.signal(sig, _handle_stop_sig)
                    except (OSError, ValueError):
                        pass

        try:
            if sys.platform == "win32" and hasattr(self._icon, "run_detached"):
                # Chạy Win32 GetMessage trên luồng riêng để luồng chính nhận Ctrl+C tức thì
                self._icon.run_detached(setup=setup)
                while not self._stop_event.wait(0.25):
                    pass
            else:
                self._icon.run(setup=setup)
        except KeyboardInterrupt:
            pass
        finally:
            if is_main_thread:
                for sig, prev in prev_handlers.items():
                    try:
                        signal.signal(sig, prev)
                    except (OSError, ValueError):
                        pass
            self._stop_event.set()
            proc = child_app_proc[0]
            if proc is not None and proc.poll() is None:
                try:
                    proc.terminate()
                except Exception:
                    pass
            if self._icon is not None:
                try:
                    self._icon.stop()
                except Exception:
                    pass
            self.icon_visible = False
            self.send_heartbeat_once()


@lru_cache(maxsize=1)
def _get_user_last_input_info_type():
    import ctypes

    class _LASTINPUTINFO(ctypes.Structure):
        _fields_ = [("cbSize", ctypes.c_uint), ("dwTime", ctypes.c_uint)]

    return _LASTINPUTINFO


def _get_user_idle_seconds() -> Optional[float]:
    """Lấy thời gian idle của phiên người dùng Windows (Session 1+) để gửi kèm heartbeat."""
    if sys.platform != "win32":
        return None
    try:
        import ctypes
        from ctypes import wintypes

        last_input_cls = _get_user_last_input_info_type()
        user32 = ctypes.windll.user32
        kernel32 = ctypes.windll.kernel32
        user32.GetLastInputInfo.argtypes = [ctypes.POINTER(last_input_cls)]
        user32.GetLastInputInfo.restype = wintypes.BOOL
        kernel32.GetTickCount64.argtypes = []
        kernel32.GetTickCount64.restype = ctypes.c_uint64

        lii = last_input_cls()
        lii.cbSize = ctypes.sizeof(last_input_cls)
        if user32.GetLastInputInfo(ctypes.byref(lii)):
            now_ms = int(kernel32.GetTickCount64()) & 0xFFFFFFFF
            millis = (now_ms - lii.dwTime) & 0xFFFFFFFF
            return max(0.0, millis / 1000.0)
    except Exception:
        pass
    return None


def _get_user_foreground_app() -> Tuple[Optional[str], Optional[str]]:
    """Lấy (tên tiến trình, đường dẫn exe) của cửa sổ đang mở trong User Session 1+ (NT2: không lấy tiêu đề)."""
    if sys.platform != "win32":
        return None, None
    try:
        import ctypes
        from ctypes import wintypes
        import psutil

        user32 = ctypes.windll.user32
        user32.GetForegroundWindow.argtypes = []
        user32.GetForegroundWindow.restype = wintypes.HWND
        user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
        user32.GetWindowThreadProcessId.restype = wintypes.DWORD

        hwnd = user32.GetForegroundWindow()
        if not hwnd:
            return None, None
        pid = wintypes.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        if not pid.value:
            return None, None
        proc = psutil.Process(pid.value)
        name = proc.name()
        try:
            exe_path = proc.exe()
        except (psutil.AccessDenied, psutil.NoSuchProcess):
            exe_path = None
        return (name.strip().lower() if name else None), exe_path
    except Exception:
        return None, None


def _load_default_ipc_token() -> str:
    env_tok = os.environ.get("OGK_IPC_TOKEN", "").strip()
    if env_tok:
        return env_tok
    explicit_file = os.environ.get("OGK_IPC_TOKEN_FILE", "").strip()
    if explicit_file:
        try:
            if os.path.exists(explicit_file):
                with open(explicit_file, "r", encoding="utf-8") as fh:
                    tok = fh.read().strip()
                    if tok:
                        return tok
        except OSError:
            pass
    local_dev_token = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "data",
        "ipc_token.txt",
    )
    # Chọn tệp token được cập nhật gần nhất giữa ProgramData và agent/data để tránh lệch token cũ/mới
    candidates = [
        r"C:\ProgramData\OGK-Agent-IPC\ipc_token.txt",
        r"C:\ProgramData\OGK-Agent\ipc_token.txt",
        local_dev_token,
    ]
    existing: List[Tuple[float, str]] = []
    for token_file in candidates:
        try:
            if os.path.isfile(token_file):
                existing.append((os.path.getmtime(token_file), token_file))
        except OSError:
            continue
    for _, token_file in sorted(existing, key=lambda x: x[0], reverse=True):
        try:
            with open(token_file, "r", encoding="utf-8") as fh:
                tok = fh.read().strip()
                if tok:
                    return tok
        except OSError:
            continue
    return ""


def build_ipc_client_from_env(demo: bool = False) -> BaseIPCClient:
    if demo or os.environ.get("OGK_TRAY_DEMO", "0") == "1":
        return MockIPCClient()
    default_port = os.environ.get("OGK_IPC_PORT", "52111").strip() or "52111"
    return LocalHttpIPCClient(
        base_url=os.environ.get("OGK_IPC_URL", f"http://127.0.0.1:{default_port}"),
        local_token=_load_default_ipc_token(),
    )


def main() -> None:  # pragma: no cover - CLI entrypoint
    parser = argparse.ArgumentParser(description="OGK-Agent Child Tray UI (User Session)")
    parser.add_argument("--demo", action="store_true", help="Chạy với Mock IPC để xem thử giao diện")
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
    ipc = build_ipc_client_from_env(demo=args.demo)
    app = OGKTrayApp(ipc_client=ipc)
    app.run()


if __name__ == "__main__":  # pragma: no cover
    main()
