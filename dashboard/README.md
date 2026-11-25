# Dashboard Phụ huynh & Màn hình Minh bạch cho Trẻ

## Yêu cầu giao diện
- Sử dụng Jinja2 + HTMX hoặc React nhẹ; **bắt buộc dùng được trên trình duyệt điện thoại** (responsive).
- **Dashboard Phụ huynh:**
  - Quản lý `1 phụ huynh : n trẻ : m thiết bị`, tạo mã ghép 8 ký tự (hạn 10 phút).
  - Cấu hình hạn mức ngày (ngày thường/cuối tuần), lịch tuần `7×48` (khung 30 phút), danh sách app/miền.
  - Duyệt yêu cầu *"Xin thêm giờ"* và *"Trang bị chặn nhầm"*; nút lệnh khẩn (< 5s).
  - Biểu đồ thời lượng ngày/tuần, top 10 ứng dụng/tên miền, số lần bị chặn, audit log, nút *"Xóa toàn bộ dữ liệu của con tôi"*.
- **Màn hình Minh bạch cho Trẻ (`child-view`):**
  - Màn hình *"Hôm nay em đã dùng gì"* (cùng bộ dữ liệu với phụ huynh, giao diện thân thiện).
  - Xem nhật ký thay đổi luật của phụ huynh (NT5).
