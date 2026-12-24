# Dashboard Phụ huynh & Màn hình Minh bạch cho Trẻ

## Yêu cầu giao diện
- Sử dụng **Jinja2 + Vanilla JS** theo phong cách `shadcn-admin` (hỗ trợ **Light / Dark Mode**, **Mobile Bottom Tab Bar**, không phụ thuộc CDN ngoài); **bắt buộc dùng được trên trình duyệt điện thoại** (responsive, hỗ trợ kéo cảm ứng Pointer Events và bàn phím).
- **Dashboard Phụ huynh:**
  - Quản lý `1 phụ huynh : n trẻ : m thiết bị`, tạo mã ghép 8 ký tự (hạn 10 phút), bật/tắt tạm nghỉ 2 giờ (F4).
  - Cấu hình hạn mức ngày (ngày thường/cuối tuần), lịch tuần dọc kiểu Google Calendar `7×48` (khung 30 phút, chế độ xem 1 ngày/7 ngày trên di động, ghi chú từng khối giờ), ngân sách nhóm ứng dụng, danh sách app/miền/đường dẫn URL.
  - Duyệt yêu cầu *"Xin thêm giờ"* và *"Trang bị chặn nhầm"*; quản lý **Nhiệm vụ thưởng giờ** (`/dashboard/rewards`); cấu hình **Bảo mật 2FA TOTP** (`/dashboard/security`); nút lệnh khẩn (< 5s).
  - Biểu đồ thời lượng ngày/tuần, top 10 ứng dụng/tên miền, số lần bị chặn, audit log (kèm trạng thái Hash Chain), nút *"Xóa toàn bộ dữ liệu của con tôi"* (giữ nguyên ghép đôi thiết bị) và nút quản trị dọn dữ liệu quá hạn 90 ngày (`/dashboard/admin/purge` cho `admin`).
- **Màn hình Minh bạch cho Trẻ (`child-view`):**
  - Màn hình *"Hôm nay em đã dùng gì"* (cùng bộ dữ liệu với phụ huynh, giao diện thân thiện), báo hoàn thành nhiệm vụ thưởng giờ.
  - Xem nhật ký thay đổi luật của phụ huynh (NT5).
