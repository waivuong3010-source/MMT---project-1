"""Unit tests cho Dashboard Phụ huynh & Màn hình Trẻ (Thành viên 3)."""

from __future__ import annotations

import json
import unittest

from dashboard.app_adapter import (
    PERMANENT_NT6_WHITELIST,
    CSRFManager,
    DashboardRenderer,
    build_demo_context,
    check_child_ownership,
    check_role_allowed,
    default_schedule_matrix_7x48,
    export_weekly_report_csv,
    parse_blocked_apps_text,
    parse_policy_form,
    validate_schedule_matrix_7x48,
)


class TestDashboard(unittest.TestCase):
    def setUp(self) -> None:
        self.renderer = DashboardRenderer()
        self.csrf = CSRFManager()
        self.demo = build_demo_context()

    def test_08_csrf_token_generation_and_verification(self) -> None:
        token = self.csrf.generate_token()
        self.assertGreaterEqual(len(token), 32)
        self.assertTrue(self.csrf.verify_token(token, token))
        self.assertFalse(self.csrf.verify_token(token, "tampered-token"))
        self.assertFalse(self.csrf.verify_token(token, None))

    def test_09_rbac_and_idor_ownership_protection(self) -> None:
        self.assertTrue(check_role_allowed("parent", ("parent", "admin")))
        self.assertFalse(check_role_allowed("child-view", ("parent", "admin")))

        # Phụ huynh 1 được truy cập trẻ của mình, bị chặn khi truy cập trẻ của Phụ huynh 2 (chống IDOR)
        self.assertTrue(check_child_ownership("parent_01", "parent", "parent_01"))
        self.assertFalse(check_child_ownership("parent_01", "parent", "parent_02"))

        # child-view chỉ xem được đúng child_id của mình
        self.assertTrue(
            check_child_ownership("child_u1", "child-view", "parent_01", "child_01", "child_01")
        )
        self.assertFalse(
            check_child_ownership("child_u1", "child-view", "parent_01", "child_01", "child_02")
        )

    def test_10_schedule_matrix_7x48_validation(self) -> None:
        matrix = default_schedule_matrix_7x48()
        validated = validate_schedule_matrix_7x48(matrix)
        self.assertEqual(len(validated), 7)
        self.assertTrue(all(len(row) == 48 for row in validated))

        with self.assertRaises(ValueError):
            validate_schedule_matrix_7x48([[1] * 48])  # Thiếu ngày
        with self.assertRaises(ValueError):
            validate_schedule_matrix_7x48([[1] * 24 for _ in range(7)])  # Thiếu khung 30 phút

    def test_11_policy_form_preserves_nt6_whitelist_and_parses_sha256(self) -> None:
        valid_sha = "b" * 64
        form = {
            "age_group": "6-11",
            "daily_quota_weekday_min": "75",
            "daily_quota_weekend_min": "120",
            "schedule_matrix_7x48": json.dumps(default_schedule_matrix_7x48()),
            "blocked_categories": ["social", "games"],
            "custom_blocked_domains": "111.gov.vn\nexample-game.test",
            "blocked_apps_text": f"game_renamed.exe|{valid_sha}",
            "safesearch_enforced": "1",
            "offline_grace_days": "3",
            "offline_fallback": "fail-open",
        }
        updated = parse_policy_form(form, self.demo["policy"])
        self.assertEqual(updated["policy_version"], self.demo["policy"]["policy_version"] + 1)
        # NT6: 111.gov.vn tuyệt đối không được phép xuất hiện trong custom_blocked_domains
        self.assertNotIn("111.gov.vn", updated["custom_blocked_domains"])
        for protected in PERMANENT_NT6_WHITELIST:
            self.assertIn(protected, updated["permanent_whitelist_domains"])
        self.assertEqual(updated["blocked_apps"][0]["sha256"], valid_sha)

        with self.assertRaises(ValueError):
            parse_blocked_apps_text("bad_app.exe|not-a-sha256")

    def test_12_render_all_responsive_templates_and_csv_export(self) -> None:
        token = self.csrf.generate_token()
        common = {
            **self.demo,
            "csrf_token": token,
            "user": "parent_demo",
            "role": "parent",
            "active_tab": "overview",
            "enroll_code": "AB12CD34",
            "enroll_ttl_sec": 600,
        }

        login_html = self.renderer.render("login.html", {"csrf_token": token, "user": None, "role": None})
        self.assertIn('name="viewport"', login_html)
        self.assertIn(token, login_html)

        parent_html = self.renderer.render("parent_dashboard.html", common)
        self.assertIn("AB12CD34", parent_html)
        self.assertIn("LOCK_NOW", parent_html)
        self.assertIn("ADD_15_MIN", parent_html)

        policy_html = self.renderer.render("policy.html", {**common, "active_tab": "policy"})
        self.assertIn("schedule_matrix_7x48", policy_html)
        self.assertIn("111.gov.vn", policy_html)

        req_html = self.renderer.render("requests.html", {**common, "active_tab": "requests"})
        self.assertIn("Xin thêm +15 phút", req_html)

        rep_html = self.renderer.render("reports.html", {**common, "active_tab": "reports"})
        self.assertIn("Xóa toàn bộ dữ liệu của con tôi", rep_html)
        self.assertIn("export.csv", rep_html)

        child_html = self.renderer.render(
            "child_view.html",
            {
                "user": "child_demo",
                "role": "child-view",
                "csrf_token": token,
                "child": self.demo["selected_child"],
                "report": self.demo["report"],
                "audit_logs": self.demo["audit_logs"],
            },
        )
        self.assertIn("Hôm nay em đã dùng gì?", child_html)
        self.assertIn("Ứng dụng này ghi nhận gì về em?", child_html)

        csv_text = export_weekly_report_csv("Bé Minh", self.demo["report"])
        self.assertIn("OGK Weekly Report,Bé Minh", csv_text)
        self.assertIn("TopApp,msedge.exe,30,minutes", csv_text)
        self.assertIn("TopDomain,olm.vn,14,queries", csv_text)


if __name__ == "__main__":
    unittest.main()
