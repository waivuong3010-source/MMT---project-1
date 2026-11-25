# Mô hình Mối đe dọa & Kiểm thử Bảo mật (THREATMODEL.md)

## 1. Phạm vi sử dụng hợp pháp & Nguyên tắc chống lạm dụng
- Sản phẩm chỉ dùng trong phạm vi gia đình (cha mẹ quản lý máy tính của con dưới độ tuổi vị thành niên) với sự đồng thuận khi ghép đôi thiết bị (enrollment).
- **Chống stalkerware:** Không có chế độ ẩn; nếu không thể hiển thị biểu tượng khay hệ thống (Tray UI), Agent bắt buộc tự dừng.

## 2. Phân tích STRIDE (Yêu cầu tối thiểu 8 mối đe dọa)

> *Bắt buộc bao gồm kịch bản "chính trẻ là người tấn công" và "sản phẩm bị lạm dụng để theo dõi người lớn (stalkerware)".*

| # | Nhóm STRIDE | Mối đe dọa / Kịch bản | Đối tượng liên quan | Mức độ | Biện pháp giảm thiểu trong thiết kế | Trạng thái / Giới hạn còn lại |
| :-: | :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | **S**poofing | Kẻ tấn công giả mạo OGK-Server (MITM) để đẩy chính sách giả hoặc đánh cắp token | Agent ↔ Server | Cao | TLS 1.2+ và **Certificate Pinning** trên Agent; từ chối kết nối nếu chứng chỉ không khớp | TODO: Kiểm thử trong lab |
| 2 | **T**ampering | **Chính trẻ là người tấn công:** Sửa tệp cấu hình/cache cục bộ trong `ProgramData` hoặc chỉnh lùi đồng hồ hệ thống để tăng giờ chơi | OGK-Agent (Local) | Cao | Tài khoản trẻ không thuộc `Administrators`; đặt ACL chỉ `SYSTEM`/`Administrators` được ghi; dùng **monotonic clock** + đối chiếu giờ server mỗi heartbeat; kiểm tra HMAC của Policy | Trẻ có quyền Admin cục bộ hoặc boot USB vẫn có thể can thiệp (phân tích tại M3) |
| 3 | **T**ampering | Trẻ đổi tên file `.exe` (vd: `game.exe` → `notepad.exe`) hoặc đổi DNS sang `8.8.8.8` / bật DoH để vượt rào | App Controller & DNS Proxy | Trung bình | Đối chiếu app bằng **SHA-256** thay vì chỉ tên file; chặn điểm cuối DoH phổ biến, trả NXDOMAIN cho canary, khóa/chuyển hướng cấu hình DNS | Ghi nhận giới hạn với VPN/DoT ngoài tầm kiểm soát DNS thuần túy (M3) |
| 4 | **R**epudiation | Phụ huynh hoặc người dùng chối bỏ việc thay đổi luật chặn/mở khóa hoặc gỡ cài đặt trái phép | Dashboard & Server | Trung bình | **Audit log** ghi đầy đủ: ai, lúc nào, IP, giá trị cũ/mới; trẻ được quyền xem log; gỡ cài đặt hợp pháp phải nhập mật khẩu phụ huynh và ghi sự kiện | TODO: Kiểm thử |
| 5 | **I**nformation Disclosure | Truy cập chéo dữ liệu trẻ em của gia đình khác (IDOR) hoặc lộ dữ liệu nhạy cảm nếu CSDL bị đánh cắp | OGK-Server API & DB | Cao | Phân quyền RBAC (`parent`, `child-view`, `admin`), kiểm tra quyền sở hữu tại tầng truy vấn; mã hóa trường nhạy cảm bằng **AES-GCM** (khóa từ env/DPAPI) | TODO: Unit & integration test IDOR |
| 6 | **I**nformation Disclosure | **Lạm dụng theo dõi người lớn (Stalkerware):** Cài lén phần mềm để theo dõi vợ/chồng hoặc nhân viên | Toàn hệ thống | Nghiêm trọng | Không có chế độ ẩn; Tray UI luôn hiển thị; thông báo khi khởi động; không thu thập nội dung/keystroke/screenshot; enrollment yêu cầu thao tác ghép mã 8 ký tự | Nêu rõ trách nhiệm pháp lý trong `PRIVACY.md` |
| 7 | **D**enial of Service | **Chính trẻ là người tấn công:** Cố tình kill tiến trình Agent hoặc spam yêu cầu xin thêm giờ / brute-force mật khẩu phụ huynh | Agent Service & Server Auth | Trung bình | Service chạy dưới `LocalSystem` với SCM Recovery Options tự khởi động lại; Rate limit theo IP, khóa 15 phút sau 5 lần đăng nhập sai | Tài khoản không có quyền Admin không thể stop service `LocalSystem` |
| 8 | **E**levation of Privilege | Khai thác lỗ hổng giao tiếp cục bộ (Named Pipe / `127.0.0.1`) giữa Tray UI (user) và Service (`SYSTEM`) để thực thi lệnh trái phép | IPC nội bộ trên Windows | Cao | Xác thực token cục bộ hoặc kiểm tra quyền ACL trên Named Pipe; chỉ cho phép tập lệnh hẹp (đọc trạng thái, gửi yêu cầu xin giờ) | TODO: Audit IPC endpoints |

---

## 3. Checklist OWASP ASVS (Áp dụng cho OGK-Server & Dashboard)
- [ ] **V2 (Authentication):** Băm mật khẩu Argon2id/scrypt, tối thiểu 10 ký tự, khóa tạm 15 phút sau 5 lần sai, rate limit theo IP.
- [ ] **V3 (Session Management):** Cookie `HttpOnly`, `Secure`, `SameSite=Lax`; hạn phiên 12 giờ; đăng xuất hủy phiên phía server; chống CSRF cho mọi thao tác ghi.
- [ ] **V4 (Access Control):** Kiểm tra sở hữu ở tầng truy vấn cho mọi endpoint (`parent`, `child-view`, `admin`), chống IDOR.
- [ ] **V6 (Stored Cryptography):** AES-GCM cho trường nhạy cảm; khóa lấy từ env/DPAPI, không hardcode trong mã nguồn.
- [ ] **V9 (Communication):** TLS 1.2+ và certificate pinning phía agent.
