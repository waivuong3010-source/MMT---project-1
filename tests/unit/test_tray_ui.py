"""Unit tests cho OGK-Agent Tray UI (Thành viên 3)."""

from __future__ import annotations

import unittest

from agent.src.tray_ui import (
    CHILD_PRIVACY_TEXT,
    AgentStatus,
    BlockNotice,
    MockIPCClient,
    OGKTrayApp,
    QuotaWarningTracker,
)


class TestTrayUI(unittest.TestCase):
    def test_01_startup_transparency_notice_nt1(self) -> None:
        ipc = MockIPCClient()
        sent: list[tuple[str, str]] = []
        app = OGKTrayApp(ipc_client=ipc, notifier=lambda t, m: sent.append((t, m)))
        app.send_startup_transparency_notice()
        self.assertEqual(len(sent), 1)
        self.assertIn("Minh bạch", sent[0][0])
        self.assertIn("OGK", sent[0][1])

    def test_02_child_privacy_text_primary_school_friendly(self) -> None:
        self.assertIn("111", CHILD_PRIVACY_TEXT)
        self.assertIn("Không đọc tin nhắn", CHILD_PRIVACY_TEXT)
        self.assertIn("Không chụp ảnh màn hình", CHILD_PRIVACY_TEXT)
        self.assertIn("Hôm nay em đã dùng gì", CHILD_PRIVACY_TEXT)

    def test_03_quota_warnings_10_5_1_and_60s_grace(self) -> None:
        tracker = QuotaWarningTracker()

        # 20 phút -> chưa cảnh báo
        self.assertEqual(tracker.evaluate(AgentStatus(remaining_minutes=20)), [])

        # 10 phút -> cảnh báo mốc 10p
        a10 = tracker.evaluate(AgentStatus(remaining_minutes=10))
        self.assertEqual(len(a10), 1)
        self.assertEqual(a10[0]["threshold_min"], 10)
        # Gọi lại vẫn ở 10 phút -> không spam
        self.assertEqual(tracker.evaluate(AgentStatus(remaining_minutes=10)), [])

        # 5 phút -> cảnh báo mốc 5p
        a5 = tracker.evaluate(AgentStatus(remaining_minutes=5))
        self.assertEqual(len(a5), 1)
        self.assertEqual(a5[0]["threshold_min"], 5)

        # 1 phút -> cảnh báo mốc 1p
        a1 = tracker.evaluate(AgentStatus(remaining_minutes=1))
        self.assertEqual(len(a1), 1)
        self.assertEqual(a1[0]["threshold_min"], 1)

        # Ân hạn 60 giây
        grace = tracker.evaluate(
            AgentStatus(remaining_minutes=0, in_grace_period=True, grace_seconds_left=60)
        )
        self.assertEqual(len(grace), 1)
        self.assertEqual(grace[0]["kind"], "grace_period")
        self.assertEqual(grace[0]["seconds_left"], 60)

        # Phụ huynh cộng +15 phút -> ngưỡng 10/5/1 được mở lại
        self.assertEqual(tracker.evaluate(AgentStatus(remaining_minutes=15, in_grace_period=False)), [])
        a10_again = tracker.evaluate(AgentStatus(remaining_minutes=10))
        self.assertEqual(len(a10_again), 1)
        self.assertEqual(a10_again[0]["threshold_min"], 10)

    def test_04_block_explanation_nt4_contains_reason_policy_and_actor(self) -> None:
        notice = BlockNotice(
            subject="game_demo.exe",
            block_type="blocked_app",
            reason="Ứng dụng thuộc danh sách chặn (trùng SHA-256)",
            policy_id="pol_v3",
            set_by="Ba/Mẹ (Phụ huynh)",
        )
        msg = notice.format_child_message()
        self.assertIn("game_demo.exe", msg)
        self.assertIn("pol_v3", msg)
        self.assertIn("Ba/Mẹ", msg)
        self.assertIn("chặn nhầm", msg)

    def test_05_anti_abuse_tray_heartbeat_stops_service_if_icon_hidden(self) -> None:
        ipc = MockIPCClient()
        app = OGKTrayApp(ipc_client=ipc, notifier=lambda *_: None)

        app.icon_visible = True
        res_ok = app.send_heartbeat_once()
        self.assertEqual(res_ok["service_action"], "CONTINUE")
        self.assertFalse(ipc.service_stopped_due_to_missing_icon)

        # Nếu icon không thể hiển thị -> Service phải tự dừng (F5)
        app.icon_visible = False
        res_stop = app.send_heartbeat_once()
        self.assertEqual(res_stop["service_action"], "STOP_SERVICE_ANTI_ABUSE")
        self.assertTrue(ipc.service_stopped_due_to_missing_icon)

    def test_06_child_requests_nt3_and_lawful_uninstall(self) -> None:
        ipc = MockIPCClient()
        r1 = ipc.submit_extra_time_request(15, "Con đang làm nốt bài tập")
        r2 = ipc.submit_false_positive_report("olm.vn", "Trang học toán của trường")
        self.assertTrue(r1["ok"])
        self.assertTrue(r2["ok"])
        self.assertEqual(len(ipc.submitted_requests), 2)

        # Gỡ cài đặt hợp pháp phải từ chối sai mật khẩu và ghi nhận khi đúng mật khẩu
        bad = ipc.request_lawful_uninstall("wrong_pw")
        self.assertFalse(bad["ok"])
        good = ipc.request_lawful_uninstall("ParentPass123!", "Chuyển máy mới")
        self.assertTrue(good["ok"])
        self.assertEqual(len(ipc.uninstall_events), 1)

    def test_07_poll_once_emits_block_notice_and_parent_response(self) -> None:
        status = AgentStatus(
            remaining_minutes=5,
            pending_block_events=[
                {
                    "type": "blocked_domain",
                    "subject": "example-social.test",
                    "reason": "Thuộc nhóm Mạng xã hội",
                    "policy_id": "pol_v3",
                }
            ],
            parent_responses=[{"approved": True, "note": "Ba đã cộng thêm 15 phút cho con!"}],
        )
        ipc = MockIPCClient(initial_status=status)
        notified: list[tuple[str, str]] = []
        app = OGKTrayApp(ipc_client=ipc, notifier=lambda t, m: notified.append((t, m)))

        emitted = app.poll_once()
        kinds = [item["kind"] for item in emitted]
        self.assertIn("quota_warning", kinds)
        self.assertIn("block_explanation", kinds)
        self.assertIn("parent_response", kinds)
        self.assertEqual(len(notified), 3)

    def test_08_status_from_service_seconds_payload(self) -> None:
        raw_from_service = {
            "used_seconds": 1800,
            "quota_seconds": 5400,
            "remaining_seconds": 3600,
            "should_lock": False,
            "grace_remaining_seconds": 0,
            "notifications": [
                {"kind": "blocked_domain", "title": "Đã chặn roblox.com", "message": "Thuộc nhóm Trò chơi"}
            ],
        }
        st = AgentStatus.from_dict(raw_from_service)
        self.assertEqual(st.used_minutes, 30)
        self.assertEqual(st.quota_minutes, 90)
        self.assertEqual(st.remaining_minutes, 60)
        self.assertFalse(st.is_locked)
        self.assertEqual(len(st.pending_block_events), 1)
        self.assertEqual(st.pending_block_events[0]["subject"], "roblox.com")

    def test_09_no_duplicate_block_events_when_both_fields_present(self) -> None:
        raw_from_service = {
            "used_minutes": 10,
            "quota_minutes": 90,
            "remaining_minutes": 80,
            "policy_id": "pol_v2",
            "pending_block_events": [
                {
                    "type": "blocked_domain",
                    "subject": "roblox.com",
                    "reason": "Thuộc nhóm Trò chơi",
                    "policy_id": "pol_v2",
                    "set_by": "Ba/Mẹ (Phụ huynh)",
                }
            ],
            "notifications": [
                {"kind": "blocked_domain", "title": "Đã chặn roblox.com", "message": "Thuộc nhóm Trò chơi"}
            ],
        }
        st = AgentStatus.from_dict(raw_from_service)
        self.assertEqual(len(st.pending_block_events), 1)
        self.assertEqual(st.pending_block_events[0]["subject"], "roblox.com")

    def test_10_poll_once_triggers_block_dialog_with_cooldown(self) -> None:
        opened: list[BlockNotice] = []
        block_ev = {
            "type": "blocked_domain",
            "subject": "restricted-sim-01.test",
            "reason": "Thuộc nhóm mô phỏng bị chặn",
            "policy_id": "pol_v5",
        }
        ipc = MockIPCClient(initial_status=AgentStatus(remaining_minutes=30, pending_block_events=[block_ev]))
        app = OGKTrayApp(
            ipc_client=ipc,
            notifier=lambda *_: None,
            block_dialog_handler=opened.append,
            block_dialog_cooldown_sec=30.0,
        )

        # Lần đầu gặp sự kiện chặn -> mở cửa sổ giải thích NT4
        app.poll_once()
        self.assertEqual(len(opened), 1)
        self.assertEqual(opened[0].subject, "restricted-sim-01.test")
        self.assertEqual(opened[0].policy_id, "pol_v5")

        # Lặp lại cùng đối tượng trong thời gian cooldown -> không mở chồng cửa sổ
        ipc.status.pending_block_events = [block_ev]
        app.poll_once()
        self.assertEqual(len(opened), 1)

        # Đối tượng khác -> vẫn mở cửa sổ bình thường
        ipc.status.pending_block_events = [
            {
                "type": "blocked_app",
                "subject": "game_demo.exe",
                "reason": "Trùng SHA-256 bị chặn",
                "policy_id": "pol_v5",
            }
        ]
        app.poll_once()
        self.assertEqual(len(opened), 2)
        self.assertEqual(opened[1].subject, "game_demo.exe")

    def test_11_child_app_view_model_states(self) -> None:
        from agent.src.child_app import COLORS, ChildAppViewModel

        normal = ChildAppViewModel.from_status(AgentStatus(used_minutes=30, quota_minutes=90, remaining_minutes=60))
        self.assertEqual(normal.progress_color, COLORS["mint"])
        self.assertIn("60 phút", normal.remaining_text)

        warn10 = ChildAppViewModel.from_status(AgentStatus(used_minutes=80, quota_minutes=90, remaining_minutes=10))
        self.assertEqual(warn10.progress_color, COLORS["amber"])

        locked = ChildAppViewModel.from_status(AgentStatus(used_minutes=90, quota_minutes=90, remaining_minutes=0, is_locked=True))
        self.assertEqual(locked.progress_color, COLORS["danger"])
        self.assertIn("tạm khóa", locked.remaining_text)


if __name__ == "__main__":
    unittest.main()
