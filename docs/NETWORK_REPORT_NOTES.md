# Checklist Phụ lục Kỹ thuật Mạng (LaTeX → `BaoCaoKyThuatMang.pdf`)

> Soạn thảo tại `docs/latex/network_report/main.tex` và biên dịch xuất ra `docs/BaoCaoKyThuatMang.pdf`.
> Bắt buộc đủ cả 6 mục M1–M6. Thiếu mục nào bị trừ điểm mục đó.

- [ ] **M1 — Sơ đồ luồng gói tin:** Vẽ đường đi đầy đủ (trình duyệt → stub resolver → DNS proxy `127.0.0.1:53` → tra cứu danh sách → phản hồi) + **ảnh chụp Wireshark/tcpdump**.
- [ ] **M2 — So sánh phương án chặn:** Bảng so sánh `hosts`, `DNS proxy cục bộ`, `proxy HTTP(S)`, `WFP` theo 5 tiêu chí (độ chính xác, khả năng chặn HTTPS, chi phí hiện thực, khả năng bị vượt, ảnh hưởng hiệu năng) + lý do chọn DNS proxy cục bộ.
- [ ] **M3 — Phân tích đường vòng (≥ 7 kỹ thuật):** Đổi DNS thủ công, DoH, DoT, VPN/proxy công cộng, truy cập bằng IP, Safe Mode, boot USB, tài khoản Windows khác, kill tiến trình. Mỗi kỹ thuật gồm: mô tả, kết quả thử nghiệm thực tế, đối phó hoặc lý do chấp nhận rủi ro.
- [ ] **M4 — Đo hiệu năng (≥ 30 mẫu/phép đo + phương pháp đo):** CPU & RAM lúc rảnh và cao điểm; độ trễ DNS (p50, p95) có và không có agent; độ trễ áp dụng policy từ dashboard xuống máy trẻ.
- [ ] **M5 — Khả năng chịu lỗi:** 3 kịch bản (mất mạng, server ngừng hoạt động, agent bị kill) — hành vi mong đợi, hành vi thực tế, thời gian phục hồi.
- [ ] **M6 — Đồng bộ thời gian:** Monotonic clock, đối chiếu giờ server mỗi heartbeat 60s, ngưỡng cảnh báo khi phát hiện chỉnh đồng hồ.
