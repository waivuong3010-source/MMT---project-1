# Khai báo sử dụng công cụ AI (AI_USAGE.md)

> Ghi nhận minh bạch mọi công cụ AI được nhóm sử dụng trong quá trình thực hiện đồ án, phần nội dung áp dụng và cách nhóm đã kiểm chứng lại (chạy thử, viết test, đối chiếu tài liệu kỹ thuật).

| Ngày | Thành viên | Công cụ AI | Mục đích / Phần áp dụng | Cách nhóm kiểm chứng & chỉnh sửa |
| :--- | :--- | :--- | :--- | :--- |
| 25/11/2026 | Leader | Trợ lý AI | Khởi tạo cấu trúc thư mục và mẫu tài liệu dự án theo đề bài | Đã đối chiếu thủ công với Mục 8 của `DoAn_UD_QL_SD_PC_TreEm.docx` |
| 05/12/2026 | TV3 | Trợ lý AI | Hỗ trợ xây dựng khung Tray UI (`tray_ui.py`), bộ template Dashboard responsive (`dashboard/`), bộ 24 kiểm thử tự động (`tests/`), bản thảo LaTeX Chương 5–6 và kịch bản video demo | Đã rà soát toàn bộ với `TECH_CONTRACT.md` & `PRIVACY.md`, chạy thực tế 24/24 unit & integration tests đạt 100% |
| 11/12/2026 | TV2 | Trợ lý AI (Claude Code) | Hỗ trợ hiện thực OGK-Server (`server/app/*`: FastAPI, SQLite WAL, Argon2id, AES-GCM, HMAC policy, CSRF, RBAC/IDOR, WebSocket lệnh khẩn, tự xóa 90 ngày), seed 234 tên miền + 60 tên miền kiểm thử, 36 unit test + 7 kịch bản tích hợp Agent↔Server thật, cập nhật THREATMODEL/PRIVACY/TECH_CONTRACT và LaTeX Chương 4 | Chạy toàn bộ `pytest tests/` (87/87 đạt); dùng 4 subagent rà soát độc lập (bảo mật phiên, giao thức Agent, nghiệp vụ, tài liệu) rồi tự kiểm chứng và sửa từng lỗi kèm test hồi quy; chạy thử dashboard thật trên trình duyệt và sửa 4 lỗi phát hiện được (CSP chặn ô chọn trẻ, audit ghi thay đổi giả, CSV injection, hiển thị `None`); chạy thử `run_server.py` qua HTTPS và kiểm TLS 1.1 bị từ chối, TLS 1.3 thành công; đối chiếu từng trường với đề bài F3/F4/F5 và mã Agent của TV1 (`policy_enforcer.canonical_policy_bytes`) |
| *Ví dụ* | *TV1* | *...* | *Gợi ý cấu trúc DNS parser UDP packet* | *Tự viết unit test với `dnslib`/Wireshark và test thực tế trên Windows 11* |
