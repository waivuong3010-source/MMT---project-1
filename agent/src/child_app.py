"""Ứng dụng Desktop giao diện hiện đại cho Máy của Trẻ (OGK Child App).

Chạy ở phiên người dùng thường (User Session, không cần quyền Administrators).
Tích hợp trực tiếp với OGK-Agent Service qua IPC cục bộ (127.0.0.1:52111 + X-OGK-Token)
hoặc chạy thử độc lập với `--demo` (MockIPCClient).

Bao phủ đầy đủ nguyên tắc:
- NT1: Minh bạch, giao diện thân thiện học sinh cấp 1 ("Ứng dụng này ghi nhận gì về em?").
- NT3: Xin thêm giờ (+15/+30/+45 phút) & Báo trang bị chặn nhầm + xem phản hồi từ Ba/Mẹ.
- NT4: Giải thích rõ lý do chặn, mã luật (policy_id) và người đặt luật.
- NT5: Màn hình "Hôm nay em đã dùng gì?" dùng cùng dữ liệu với phụ huynh + Audit Log.
- F4/F5: Gỡ cài đặt hợp pháp có mật khẩu phụ huynh & gửi tray heartbeat chống lạm dụng.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime
import os
from pathlib import Path
import sys
import threading
import tkinter as tk
from tkinter import messagebox, ttk
from typing import Any, Dict, List, Optional

AGENT_DIR = Path(__file__).resolve().parents[1]
if str(AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(AGENT_DIR))

from src.tray_ui import (  # noqa: E402
    AgentStatus,
    BaseIPCClient,
    BlockNotice,
    QuotaWarningTracker,
    build_ipc_client_from_env,
)

# Bảng màu hiện đại, thân thiện với học sinh (Windows 11 / Soft Blue-Mint)
COLORS = {
    "bg": "#f1f5f9",
    "surface": "#ffffff",
    "surface_alt": "#f8fafc",
    "primary": "#2563eb",
    "primary_dark": "#1d4ed8",
    "primary_soft": "#eff6ff",
    "mint": "#10b981",
    "mint_soft": "#ecfdf5",
    "amber": "#d97706",
    "amber_soft": "#fffbeb",
    "danger": "#dc2626",
    "danger_soft": "#fef2f2",
    "text": "#0f172a",
    "muted": "#64748b",
    "border": "#e2e8f0",
}


@dataclass
class ChildAppViewModel:
    """Tính toán trạng thái hiển thị cho Child App (tách logic để unit test không cần GUI)."""

    remaining_text: str
    used_text: str
    progress_percent: float
    progress_color: str
    status_badge_text: str
    status_badge_color: str

    @classmethod
    def from_status(cls, status: AgentStatus, demo_mode: bool = False) -> "ChildAppViewModel":
        quota = max(1, status.quota_minutes)
        pct = min(100.0, max(0.0, (status.used_minutes / quota) * 100.0))

        if status.is_locked:
            color = COLORS["danger"]
            rem_text = "Đã hết giờ — Máy đang tạm khóa"
        elif status.in_grace_period:
            color = COLORS["danger"]
            rem_text = f"Ân hạn {status.grace_seconds_left} giây — Hãy lưu bài ngay!"
        elif status.remaining_minutes <= 5:
            color = COLORS["danger"]
            rem_text = f"Còn {status.remaining_minutes} phút hôm nay"
        elif status.remaining_minutes <= 10:
            color = COLORS["amber"]
            rem_text = f"Còn {status.remaining_minutes} phút hôm nay"
        else:
            color = COLORS["mint"]
            rem_text = f"Còn {status.remaining_minutes} phút hôm nay"

        if demo_mode:
            badge_text = "Chế độ Demo (Mock IPC)"
            badge_color = COLORS["amber"]
        elif not status.online:
            badge_text = "Đang chờ kết nối OGK-Agent"
            badge_color = COLORS["muted"]
        elif status.is_locked:
            badge_text = "Đang tạm khóa"
            badge_color = COLORS["danger"]
        else:
            badge_text = "OGK đang bảo vệ & đồng hành"
            badge_color = COLORS["mint"]

        return cls(
            remaining_text=rem_text,
            used_text=f"Đã dùng {status.used_minutes} / {status.quota_minutes} phút • Quy định {status.policy_id}",
            progress_percent=pct,
            progress_color=color,
            status_badge_text=badge_text,
            status_badge_color=badge_color,
        )


class OGKChildDesktopApp:
    """Cửa sổ ứng dụng Desktop hiện đại cho Máy của Trẻ."""

    def __init__(
        self,
        ipc_client: BaseIPCClient,
        demo_mode: bool = False,
        poll_interval_ms: int = 5000,
        heartbeat_interval_ms: int = 15000,
    ) -> None:
        self.ipc = ipc_client
        self.demo_mode = demo_mode
        self.poll_interval_ms = poll_interval_ms
        self.heartbeat_interval_ms = heartbeat_interval_ms
        self.warning_tracker = QuotaWarningTracker()
        self.recent_notices: List[Dict[str, str]] = []
        self._running = True

        self.root = tk.Tk()
        self.root.title("OGK — Người bạn đồng hành dùng máy tính an toàn")
        self.root.geometry("860x640")
        self.root.minsize(720, 560)
        self.root.configure(bg=COLORS["bg"])

        self._configure_styles()
        self._build_layout()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

    def _configure_styles(self) -> None:
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass

        style.configure("TNotebook", background=COLORS["bg"], borderwidth=0)
        style.configure(
            "TNotebook.Tab",
            background="#e2e8f0",
            foreground=COLORS["text"],
            padding=(16, 9),
            font=("Segoe UI", 10, "bold"),
            borderwidth=0,
        )
        style.map(
            "TNotebook.Tab",
            background=[("selected", COLORS["surface"])],
            foreground=[("selected", COLORS["primary"])],
        )
        style.configure(
            "OGK.Treeview",
            background=COLORS["surface"],
            fieldbackground=COLORS["surface"],
            foreground=COLORS["text"],
            rowheight=28,
            font=("Segoe UI", 9),
            borderwidth=0,
        )
        style.configure(
            "OGK.Treeview.Heading",
            background=COLORS["surface_alt"],
            foreground=COLORS["muted"],
            font=("Segoe UI", 9, "bold"),
            relief="flat",
        )

    def _build_layout(self) -> None:
        # 1. Header Banner
        header = tk.Frame(self.root, bg=COLORS["primary"], padx=22, pady=16)
        header.pack(fill=tk.X)

        left_hdr = tk.Frame(header, bg=COLORS["primary"])
        left_hdr.pack(side=tk.LEFT, fill=tk.Y)

        self.greeting_label = tk.Label(
            left_hdr,
            text="Chào em! OGK đang đồng hành cùng em",
            bg=COLORS["primary"],
            fg="#ffffff",
            font=("Segoe UI", 15, "bold"),
        )
        self.greeting_label.pack(anchor="w")

        tk.Label(
            left_hdr,
            text="Công cụ đồng hành minh bạch — không ẩn lén, không đọc tin nhắn hay chụp màn hình",
            bg=COLORS["primary"],
            fg="#dbeafe",
            font=("Segoe UI", 9),
        ).pack(anchor="w", pady=(2, 0))

        self.badge_label = tk.Label(
            header,
            text="● Đang kết nối...",
            bg=COLORS["mint"],
            fg="#ffffff",
            font=("Segoe UI", 9, "bold"),
            padx=12,
            pady=5,
        )
        self.badge_label.pack(side=tk.RIGHT, anchor="center")

        # 2. Screen-Time Hero Card
        hero_wrap = tk.Frame(self.root, bg=COLORS["bg"], padx=18, pady=12)
        hero_wrap.pack(fill=tk.X)

        hero = tk.Frame(
            hero_wrap,
            bg=COLORS["surface"],
            highlightbackground=COLORS["border"],
            highlightthickness=1,
            padx=18,
            pady=14,
        )
        hero.pack(fill=tk.X)

        top_row = tk.Frame(hero, bg=COLORS["surface"])
        top_row.pack(fill=tk.X)

        self.remaining_label = tk.Label(
            top_row,
            text="Còn -- phút hôm nay",
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=("Segoe UI", 17, "bold"),
        )
        self.remaining_label.pack(side=tk.LEFT)

        tk.Button(
            top_row,
            text="Làm mới",
            command=self._refresh_now,
            bg=COLORS["surface_alt"],
            fg=COLORS["text"],
            relief="solid",
            bd=1,
            font=("Segoe UI", 9, "bold"),
            padx=12,
            pady=4,
            cursor="hand2",
        ).pack(side=tk.RIGHT)

        self.used_label = tk.Label(
            hero,
            text="Đang đồng bộ trạng thái với OGK-Agent...",
            bg=COLORS["surface"],
            fg=COLORS["muted"],
            font=("Segoe UI", 9),
        )
        self.used_label.pack(anchor="w", pady=(3, 8))

        self.progress_canvas = tk.Canvas(
            hero, height=14, bg="#e2e8f0", highlightthickness=0, bd=0
        )
        self.progress_canvas.pack(fill=tk.X)
        self._progress_bar_id = self.progress_canvas.create_rectangle(
            0, 0, 0, 14, fill=COLORS["mint"], width=0
        )

        # Banner cảnh báo động (10/5/1 phút, ân hạn 60s, hoặc thông báo chặn NT4)
        self.alert_banner = tk.Label(
            hero,
            text="",
            bg=COLORS["amber_soft"],
            fg="#92400e",
            font=("Segoe UI", 9, "bold"),
            anchor="w",
            justify=tk.LEFT,
            padx=10,
            pady=6,
            wraplength=760,
        )

        # 3. Tabs chính
        body = tk.Frame(self.root, bg=COLORS["bg"], padx=18)
        body.pack(fill=tk.BOTH, expand=True, pady=(0, 14))

        self.notebook = ttk.Notebook(body)
        self.notebook.pack(fill=tk.BOTH, expand=True)

        self._build_tab_requests()
        self._build_tab_transparency()
        self._build_tab_privacy()
        self._build_tab_settings()

    def _make_card(self, parent: tk.Widget, title: str, subtitle: str = "") -> tk.Frame:
        card = tk.Frame(
            parent,
            bg=COLORS["surface"],
            highlightbackground=COLORS["border"],
            highlightthickness=1,
            padx=14,
            pady=12,
        )
        tk.Label(
            card,
            text=title,
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=("Segoe UI", 11, "bold"),
        ).pack(anchor="w")
        if subtitle:
            tk.Label(
                card,
                text=subtitle,
                bg=COLORS["surface"],
                fg=COLORS["muted"],
                font=("Segoe UI", 8),
                wraplength=360,
                justify=tk.LEFT,
            ).pack(anchor="w", pady=(2, 8))
        return card

    def _build_tab_requests(self) -> None:
        tab = tk.Frame(self.notebook, bg=COLORS["surface"], padx=14, pady=14)
        self.notebook.add(tab, text="  Xin phép & Thông báo (NT3/NT4)  ")

        grid = tk.Frame(tab, bg=COLORS["surface"])
        grid.pack(fill=tk.X)
        grid.columnconfigure(0, weight=1, uniform="req")
        grid.columnconfigure(1, weight=1, uniform="req")

        # Card 1: Xin thêm giờ
        c_time = self._make_card(
            grid,
            "Xin thêm giờ học / giải trí",
            "Gửi lời nhắn tới Ba/Mẹ để xin cộng thêm thời gian hôm nay.",
        )
        c_time.grid(row=0, column=0, sticky="nsew", padx=(0, 8))

        self.extra_min_var = tk.IntVar(value=15)
        radio_row = tk.Frame(c_time, bg=COLORS["surface"])
        radio_row.pack(anchor="w", pady=(2, 6))
        for mins in (15, 30, 45):
            tk.Radiobutton(
                radio_row,
                text=f"+{mins} phút",
                variable=self.extra_min_var,
                value=mins,
                bg=COLORS["surface"],
                font=("Segoe UI", 9, "bold"),
            ).pack(side=tk.LEFT, padx=(0, 10))

        tk.Label(c_time, text="Lý do gửi Ba/Mẹ:", bg=COLORS["surface"], font=("Segoe UI", 9)).pack(anchor="w")
        self.extra_reason_entry = tk.Entry(c_time, font=("Segoe UI", 9), relief="solid", bd=1)
        self.extra_reason_entry.insert(0, "Con đang làm nốt bài tập trên lớp")
        self.extra_reason_entry.pack(fill=tk.X, ipady=4, pady=(2, 10))

        tk.Button(
            c_time,
            text="Gửi yêu cầu Xin thêm giờ",
            command=self._submit_extra_time,
            bg=COLORS["primary"],
            fg="#ffffff",
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padx=12,
            pady=6,
            cursor="hand2",
        ).pack(anchor="w")

        # Card 2: Báo chặn nhầm
        c_fp = self._make_card(
            grid,
            "Em nghĩ trang này bị chặn nhầm",
            "Nếu trang web học tập bị khóa, hãy nhập tên trang để Ba/Mẹ mở lại nhé.",
        )
        c_fp.grid(row=0, column=1, sticky="nsew", padx=(8, 0))

        tk.Label(c_fp, text="Tên trang web / ứng dụng:", bg=COLORS["surface"], font=("Segoe UI", 9)).pack(anchor="w")
        self.fp_subject_entry = tk.Entry(c_fp, font=("Segoe UI", 9), relief="solid", bd=1)
        self.fp_subject_entry.insert(0, "scratch.mit.edu")
        self.fp_subject_entry.pack(fill=tk.X, ipady=4, pady=(2, 6))

        tk.Label(c_fp, text="Em dùng trang này để làm gì?", bg=COLORS["surface"], font=("Segoe UI", 9)).pack(anchor="w")
        self.fp_reason_entry = tk.Entry(c_fp, font=("Segoe UI", 9), relief="solid", bd=1)
        self.fp_reason_entry.insert(0, "Trang học lập trình thầy cô giao")
        self.fp_reason_entry.pack(fill=tk.X, ipady=4, pady=(2, 10))

        tk.Button(
            c_fp,
            text="Gửi báo cáo Chặn nhầm",
            command=self._submit_false_positive,
            bg=COLORS["amber"],
            fg="#ffffff",
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padx=12,
            pady=6,
            cursor="hand2",
        ).pack(anchor="w")

        # Khu vực nhật ký thông báo chặn (NT4) & phản hồi phụ huynh (NT3)
        tk.Label(
            tab,
            text="Thông báo gần đây (Giải thích lý do chặn NT4 & Phản hồi từ Ba/Mẹ)",
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=("Segoe UI", 10, "bold"),
        ).pack(anchor="w", pady=(14, 6))

        self.notices_text = tk.Text(
            tab,
            height=7,
            bg=COLORS["surface_alt"],
            fg=COLORS["text"],
            font=("Segoe UI", 9),
            relief="solid",
            bd=1,
            padx=10,
            pady=8,
            wrap=tk.WORD,
            state=tk.DISABLED,
        )
        self.notices_text.pack(fill=tk.BOTH, expand=True)
        self._append_notice(
            "Chào mừng (NT1)",
            "Ứng dụng OGK đang hoạt động minh bạch. Mọi lần tạm khóa đều sẽ hiển thị rõ lý do và quy định tại đây.",
        )

    def _build_tab_transparency(self) -> None:
        tab = tk.Frame(self.notebook, bg=COLORS["surface"], padx=14, pady=14)
        self.notebook.add(tab, text="  Hôm nay em đã dùng gì? (NT5)  ")

        tk.Label(
            tab,
            text="Dữ liệu này giống hệt những gì Ba/Mẹ xem trên Dashboard (Minh bạch hai chiều — NT5).",
            bg=COLORS["surface"],
            fg=COLORS["muted"],
            font=("Segoe UI", 9),
        ).pack(anchor="w", pady=(0, 8))

        tables_row = tk.Frame(tab, bg=COLORS["surface"])
        tables_row.pack(fill=tk.BOTH, expand=True)
        tables_row.columnconfigure(0, weight=1)
        tables_row.columnconfigure(1, weight=1)

        # Bảng ứng dụng
        f_apps = tk.Frame(tables_row, bg=COLORS["surface"])
        f_apps.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
        tk.Label(f_apps, text="Ứng dụng em đã mở", bg=COLORS["surface"], font=("Segoe UI", 10, "bold")).pack(anchor="w")
        self.apps_tree = ttk.Treeview(f_apps, columns=("app", "mins"), show="headings", height=5, style="OGK.Treeview")
        self.apps_tree.heading("app", text="Phần mềm")
        self.apps_tree.heading("mins", text="Thời gian")
        self.apps_tree.column("app", width=180)
        self.apps_tree.column("mins", width=90, anchor="e")
        self.apps_tree.pack(fill=tk.BOTH, expand=True, pady=(4, 0))

        # Bảng tên miền cấp 2
        f_doms = tk.Frame(tables_row, bg=COLORS["surface"])
        f_doms.grid(row=0, column=1, sticky="nsew", padx=(8, 0))
        tk.Label(f_doms, text="Trang web chính (chỉ tên miền cấp 2)", bg=COLORS["surface"], font=("Segoe UI", 10, "bold")).pack(anchor="w")
        self.doms_tree = ttk.Treeview(f_doms, columns=("dom", "cnt"), show="headings", height=5, style="OGK.Treeview")
        self.doms_tree.heading("dom", text="Trang web")
        self.doms_tree.heading("cnt", text="Số lượt")
        self.doms_tree.column("dom", width=180)
        self.doms_tree.column("cnt", width=90, anchor="e")
        self.doms_tree.pack(fill=tk.BOTH, expand=True, pady=(4, 0))

        # Nhật ký thay đổi luật của Ba/Mẹ (Audit Log)
        tk.Label(
            tab,
            text="Nhật ký thay đổi quy định của Ba/Mẹ (Audit Log)",
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=("Segoe UI", 10, "bold"),
        ).pack(anchor="w", pady=(12, 4))

        self.audit_tree = ttk.Treeview(tab, columns=("ts", "actor", "action"), show="headings", height=5, style="OGK.Treeview")
        self.audit_tree.heading("ts", text="Thời gian")
        self.audit_tree.heading("actor", text="Người thay đổi")
        self.audit_tree.heading("action", text="Nội dung")
        self.audit_tree.column("ts", width=155)
        self.audit_tree.column("actor", width=120)
        self.audit_tree.column("action", width=460)
        self.audit_tree.pack(fill=tk.BOTH, expand=True)

    def _build_tab_privacy(self) -> None:
        tab = tk.Frame(self.notebook, bg=COLORS["surface"], padx=14, pady=14)
        self.notebook.add(tab, text="  Ứng dụng ghi nhận gì về em? (NT1)  ")

        cards = [
            (
                COLORS["primary_soft"],
                "#1e40af",
                "1. Ứng dụng CÓ ghi nhận những gì?",
                "• Tên phần mềm em mở (ví dụ: phần mềm học tập, trò chơi) và thời gian em dùng.\n"
                "• Tên trang web chính em ghé thăm (ví dụ: truonghoc.edu.vn) — KHÔNG lưu đường dẫn chi tiết.\n"
                "• Các lần em bấm nút 'Xin thêm giờ' hoặc 'Em nghĩ trang này bị chặn nhầm'.",
            ),
            (
                COLORS["mint_soft"],
                "#065f46",
                "2. Ứng dụng KHÔNG BAO GIỜ làm gì?",
                "• KHÔNG đọc tin nhắn, email, bài tập hay mật khẩu của em.\n"
                "• KHÔNG chụp ảnh màn hình hay ghi lại phím em gõ (keylogger).\n"
                "• KHÔNG chạy ẩn lén lút: biểu tượng OGK luôn hiển thị rõ trên máy em.",
            ),
            (
                COLORS["amber_soft"],
                "#92400e",
                "3. Quyền của em & Các trang LUÔN LUÔN MỞ (NT6)",
                "• Em luôn xem được thời gian dùng máy giống hệt Ba/Mẹ và xem Ba/Mẹ đã đổi quy định gì.\n"
                "• Các cổng học tập của trường và Tổng đài Quốc gia Bảo vệ Trẻ em (111 / 111.gov.vn) LUÔN LUÔN MỞ để bảo vệ em.",
            ),
        ]
        for bg, fg, title, body_text in cards:
            box = tk.Frame(tab, bg=bg, padx=14, pady=12, highlightbackground=COLORS["border"], highlightthickness=1)
            box.pack(fill=tk.X, pady=(0, 10))
            tk.Label(box, text=title, bg=bg, fg=fg, font=("Segoe UI", 10, "bold")).pack(anchor="w")
            tk.Label(box, text=body_text, bg=bg, fg=COLORS["text"], font=("Segoe UI", 9), justify=tk.LEFT, wraplength=760).pack(
                anchor="w", pady=(4, 0)
            )

    def _build_tab_settings(self) -> None:
        tab = tk.Frame(self.notebook, bg=COLORS["surface"], padx=14, pady=12)
        self.notebook.add(tab, text="  Phụ huynh & Ghép đôi  ")

        grid = tk.Frame(tab, bg=COLORS["surface"])
        grid.pack(fill=tk.X)
        grid.columnconfigure(0, weight=1, uniform="set")
        grid.columnconfigure(1, weight=1, uniform="set")

        # Cột trái: Ghép đôi thiết bị trực tiếp trên UI (không cần terminal)
        enroll_card = self._make_card(
            grid,
            "Ghép đôi Thiết bị (Không cần Terminal)",
            "Nhập địa chỉ OGK-Server (hoặc link Cloudflare) và mã 8 ký tự tạo trên Dashboard Phụ huynh.",
        )
        enroll_card.grid(row=0, column=0, sticky="nsew", padx=(0, 8))

        tk.Label(enroll_card, text="Địa chỉ OGK-Server:", bg=COLORS["surface"], font=("Segoe UI", 9)).pack(anchor="w")
        self.enroll_server_entry = tk.Entry(enroll_card, font=("Segoe UI", 9), relief="solid", bd=1)
        self.enroll_server_entry.insert(0, os.environ.get("OGK_SERVER_URL", "https://localhost:8443"))
        self.enroll_server_entry.pack(fill=tk.X, ipady=4, pady=(2, 6))

        tk.Label(enroll_card, text="Mã ghép đôi 8 ký tự:", bg=COLORS["surface"], font=("Segoe UI", 9)).pack(anchor="w")
        self.enroll_code_entry = tk.Entry(enroll_card, font=("Consolas", 11, "bold"), relief="solid", bd=1)
        self.enroll_code_entry.pack(fill=tk.X, ipady=4, pady=(2, 8))

        self.enroll_status_label = tk.Label(
            enroll_card,
            text=f"Kênh IPC: {getattr(self.ipc, 'base_url', 'MockIPCClient (Demo)')}",
            bg=COLORS["surface"],
            fg=COLORS["muted"],
            font=("Segoe UI", 8),
        )
        self.enroll_status_label.pack(anchor="w", pady=(0, 8))

        tk.Button(
            enroll_card,
            text="Ghép đôi thiết bị ngay",
            command=self._submit_enroll,
            bg=COLORS["primary"],
            fg="#ffffff",
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padx=12,
            pady=6,
            cursor="hand2",
        ).pack(anchor="w")

        # Cột phải: Gỡ cài đặt hợp pháp (F4)
        uninst = self._make_card(
            grid,
            "Gỡ cài đặt hợp pháp (Chỉ dành cho Phụ huynh)",
            "Nhập mật khẩu tài khoản Phụ huynh để xác thực gỡ cài đặt và ghi Audit Log (F4).",
        )
        uninst.grid(row=0, column=1, sticky="nsew", padx=(8, 0))

        tk.Label(uninst, text="Mật khẩu Phụ huynh:", bg=COLORS["surface"], font=("Segoe UI", 9)).pack(anchor="w")
        self.uninstall_pw_entry = tk.Entry(uninst, show="*", font=("Segoe UI", 9), relief="solid", bd=1)
        self.uninstall_pw_entry.pack(fill=tk.X, ipady=4, pady=(2, 6))

        tk.Label(uninst, text="Lý do gỡ (tùy chọn):", bg=COLORS["surface"], font=("Segoe UI", 9)).pack(anchor="w")
        self.uninstall_reason_entry = tk.Entry(uninst, font=("Segoe UI", 9), relief="solid", bd=1)
        self.uninstall_reason_entry.pack(fill=tk.X, ipady=4, pady=(2, 10))

        tk.Button(
            uninst,
            text="Xác thực Gỡ cài đặt hợp pháp",
            command=self._submit_uninstall,
            bg=COLORS["danger"],
            fg="#ffffff",
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padx=12,
            pady=6,
            cursor="hand2",
        ).pack(anchor="w")

    # --- Hành động & Đồng bộ định kỳ ---

    def _append_notice(self, title: str, body: str) -> None:
        now_str = datetime.now().strftime("%H:%M:%S")
        self.notices_text.configure(state=tk.NORMAL)
        self.notices_text.insert("1.0", f"[{now_str}] {title}\n{body}\n{'─' * 68}\n")
        self.notices_text.configure(state=tk.DISABLED)

    def _submit_extra_time(self) -> None:
        mins = int(self.extra_min_var.get())
        reason = self.extra_reason_entry.get().strip()
        res = self.ipc.submit_extra_time_request(mins, reason)
        if res.get("ok"):
            self._append_notice("Đã gửi yêu cầu Xin thêm giờ", f"Xin +{mins} phút — Lý do: {reason}")
            messagebox.showinfo("Đã gửi Ba/Mẹ", f"Yêu cầu xin thêm +{mins} phút đã được gửi tới Ba/Mẹ!", parent=self.root)
        else:
            messagebox.showwarning("Chưa gửi được", f"Lỗi: {res.get('error', 'Không kết nối được Agent')}", parent=self.root)

    def _submit_false_positive(self) -> None:
        subj = self.fp_subject_entry.get().strip()
        reason = self.fp_reason_entry.get().strip()
        if not subj:
            messagebox.showwarning("Thiếu thông tin", "Em hãy nhập tên trang web hoặc ứng dụng nhé!", parent=self.root)
            return
        res = self.ipc.submit_false_positive_report(subj, reason)
        if res.get("ok"):
            self._append_notice("Đã báo Chặn nhầm", f"Trang/ứng dụng: {subj} — Lý do: {reason}")
            messagebox.showinfo("Đã gửi Ba/Mẹ", f"Đã gửi báo cáo chặn nhầm cho '{subj}' tới Ba/Mẹ!", parent=self.root)
        else:
            messagebox.showwarning("Chưa gửi được", f"Lỗi: {res.get('error', 'Không kết nối được Agent')}", parent=self.root)

    def _submit_enroll(self) -> None:
        code = self.enroll_code_entry.get().strip().upper()
        server_url = self.enroll_server_entry.get().strip()
        if len(code) != 8:
            messagebox.showwarning("Mã chưa đúng", "Vui lòng nhập đúng mã ghép đôi gồm 8 ký tự.", parent=self.root)
            return
        self.enroll_status_label.configure(text="Đang ghép đôi với OGK-Server...", fg=COLORS["primary"])

        def worker() -> None:
            res = self.ipc.enroll_device(code, server_url)

            def finish() -> None:
                if res.get("ok"):
                    dev_id = res.get("device_id", "")
                    self.enroll_code_entry.delete(0, tk.END)
                    self.enroll_status_label.configure(
                        text=f"Đã ghép đôi thành công! device_id={dev_id}", fg=COLORS["mint"]
                    )
                    self._append_notice("Ghép đôi thành công", f"Thiết bị {dev_id} đã kết nối với {server_url}.")
                    messagebox.showinfo(
                        "Ghép đôi thành công",
                        f"Máy tính đã được ghép đôi thành công (device_id: {dev_id})!",
                        parent=self.root,
                    )
                    self._refresh_now()
                else:
                    err = str(res.get("error", "Không thể ghép đôi"))
                    self.enroll_status_label.configure(text=f"Lỗi: {err}", fg=COLORS["danger"])
                    messagebox.showerror("Ghép đôi thất bại", err, parent=self.root)

            if self._running:
                self.root.after(0, finish)

        threading.Thread(target=worker, daemon=True).start()

    def _submit_uninstall(self) -> None:
        pw = self.uninstall_pw_entry.get()
        reason = self.uninstall_reason_entry.get().strip()
        if not pw:
            messagebox.showwarning("Thiếu mật khẩu", "Vui lòng nhập mật khẩu Phụ huynh.", parent=self.root)
            return
        res = self.ipc.request_lawful_uninstall(pw, reason)
        if res.get("ok"):
            self.uninstall_pw_entry.delete(0, tk.END)
            messagebox.showinfo(
                "Xác thực thành công",
                "Đã ghi nhận sự kiện gỡ cài đặt hợp pháp vào Audit Log. Phụ huynh có thể gỡ dịch vụ bằng quyền Admin.",
                parent=self.root,
            )
        else:
            messagebox.showerror("Từ chối", str(res.get("error", "Mật khẩu phụ huynh không đúng.")), parent=self.root)

    def _apply_status_ui(self, status: AgentStatus, transparency: Dict[str, Any]) -> None:
        vm = ChildAppViewModel.from_status(status, demo_mode=self.demo_mode)
        self.greeting_label.configure(text=f"Chào {status.child_name}! OGK đang đồng hành cùng em")
        self.badge_label.configure(text=f"● {vm.status_badge_text}", bg=vm.status_badge_color)
        self.remaining_label.configure(text=vm.remaining_text)
        self.used_label.configure(text=vm.used_text)

        width = max(self.progress_canvas.winfo_width(), 200)
        fill_w = int(width * (vm.progress_percent / 100.0))
        self.progress_canvas.coords(self._progress_bar_id, 0, 0, fill_w, 14)
        self.progress_canvas.itemconfig(self._progress_bar_id, fill=vm.progress_color)

        # Cảnh báo 10/5/1 phút & ân hạn 60s
        alerts = self.warning_tracker.evaluate(status)
        if alerts:
            latest = alerts[-1]
            self.alert_banner.configure(text=f"⚠ {latest['title']}: {latest['message']}")
            self.alert_banner.pack(fill=tk.X, pady=(10, 0))
            self._append_notice(latest["title"], latest["message"])

        # Thông báo chặn NT4
        for raw_block in status.pending_block_events:
            notice = BlockNotice(
                subject=str(raw_block.get("subject", "Không rõ")),
                block_type=str(raw_block.get("type", "blocked_domain")),
                reason=str(raw_block.get("reason", "Thuộc nhóm nội dung tạm khóa")),
                policy_id=str(raw_block.get("policy_id", status.policy_id)),
            )
            self._append_notice(f"Tạm khóa: {notice.subject} (NT4)", notice.format_child_message())

        # Phản hồi phụ huynh NT3
        for resp in status.parent_responses:
            dec = "đã đồng ý" if resp.get("approved") else "chưa thể đồng ý"
            note = resp.get("note", "")
            self._append_notice("Phản hồi từ Ba/Mẹ (NT3)", f"Ba/Mẹ {dec}. {note}".strip())

        # Cập nhật bảng NT5
        if transparency.get("ok"):
            for tree in (self.apps_tree, self.doms_tree, self.audit_tree):
                for item in tree.get_children():
                    tree.delete(item)
            for app in transparency.get("top_apps", []):
                self.apps_tree.insert("", tk.END, values=(app.get("subject", ""), f"{app.get('minutes', 0)} phút"))
            for dom in transparency.get("top_domains", []):
                self.doms_tree.insert("", tk.END, values=(dom.get("subject", ""), f"{dom.get('count', 0)} lượt"))
            for log in transparency.get("audit_logs", []):
                self.audit_tree.insert("", tk.END, values=(log.get("ts", ""), log.get("actor", ""), log.get("action", "")))

    def _refresh_now(self) -> None:
        def worker() -> None:
            status = self.ipc.get_status()
            trans = self.ipc.get_today_usage_and_audit()
            if self._running:
                self.root.after(0, lambda: self._apply_status_ui(status, trans))

        threading.Thread(target=worker, daemon=True).start()

    def _schedule_poll(self) -> None:
        if not self._running:
            return
        self._refresh_now()
        self.root.after(self.poll_interval_ms, self._schedule_poll)

    def _schedule_heartbeat(self) -> None:
        if not self._running:
            return
        threading.Thread(target=lambda: self.ipc.send_tray_heartbeat(icon_visible=True), daemon=True).start()
        self.root.after(self.heartbeat_interval_ms, self._schedule_heartbeat)

    def _on_close(self) -> None:
        self._running = False
        self.root.destroy()

    def run(self) -> None:
        self._schedule_heartbeat()
        self._schedule_poll()
        self.root.mainloop()


def launch_child_app(demo: bool = False) -> None:
    ipc = build_ipc_client_from_env(demo=demo)
    app = OGKChildDesktopApp(ipc_client=ipc, demo_mode=demo or os.environ.get("OGK_TRAY_DEMO", "0") == "1")
    app.run()


def main() -> None:
    parser = argparse.ArgumentParser(description="OGK Child Desktop App (User Session)")
    parser.add_argument("--demo", action="store_true", help="Chạy với Mock IPC để xem thử giao diện")
    args = parser.parse_args()
    launch_child_app(demo=args.demo)


if __name__ == "__main__":
    main()
