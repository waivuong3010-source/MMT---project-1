# Kịch bản Quay & Dựng Video Demo (`/demo/video.mp4`)

> **Thời lượng mục tiêu:** 5–7 phút | **Ngôn ngữ:** Thuyết minh hoặc phụ đề tiếng Việt rõ ràng | **Độ phân giải:** 1080p (1920×1080).
> **Lưu ý đạo đức:** Tuyệt đối chỉ dùng bộ 60 tên miền mô phỏng an toàn (`server/seed/test_domains.csv`), không dùng tên miền người lớn thật.

## Danh sách phân cảnh bắt buộc

| Mốc thời gian | Phân cảnh | Nội dung cần quay & thể hiện rõ |
| :--- | :--- | :--- |
| **00:00 – 00:40** | 1. Giới thiệu & Minh bạch NT1 | Khởi chạy OGK trên máy Windows (tài khoản trẻ **không phải Admin**). Quay rõ biểu tượng khiên OGK ở khay hệ thống + thông báo khởi động minh bạch. Mở màn hình **"Ứng dụng này ghi nhận gì về em?"** (ngôn ngữ cấp 1). |
| **00:40 – 01:30** | 2. Ghép đôi & Dashboard Mobile | Mở Dashboard Phụ huynh trên **trình duyệt điện thoại** (hoặc Chrome DevTools Mobile Viewport). Tạo mã ghép đôi 8 ký tự (đếm ngược 10 phút), cấu hình hạn mức ngày & ma trận lịch tuần `7×48`. |
| **01:30 – 02:30** | 3. Chặn App theo SHA-256 & NT4 | Chạy ứng dụng game mẫu -> bị chặn + hiện cửa sổ giải thích lý do (`policy_id`, người đặt luật). Đổi tên file `.exe` sang tên khác (ví dụ `baitap.exe`) -> chạy lại -> **vẫn bị chặn nhờ SHA-256**. |
| **02:30 – 03:30** | 4. Lọc DNS, SafeSearch & NT6 | Truy cập 1 tên miền mô phỏng trong nhóm bị chặn -> bị chặn kèm giải thích. Kiểm tra SafeSearch (`forcesafesearch`). Truy cập trang giáo dục / `111.gov.vn` -> **luôn mở (NT6)**. |
| **03:30 – 04:30** | 5. Cảnh báo 10/5/1p, Ân hạn 60s & NT3 | Mô phỏng sắp hết giờ: quay thông báo còn **10, 5, 1 phút** và khoảng **ân hạn 60 giây**. Trẻ bấm **"Xin thêm giờ"** và **"Em nghĩ trang này bị chặn nhầm"**. Phụ huynh mở Dashboard mobile duyệt đồng ý -> trẻ nhận phản hồi & được cộng thêm giờ. |
| **04:30 – 05:30** | 6. Minh bạch NT5, Lệnh khẩn & Xóa dữ liệu | Mở màn hình **"Hôm nay em đã dùng gì?"** (trên Tray UI hoặc `child-view`) đối chiếu với Dashboard Phụ huynh + xem **Audit Log**. Bấm lệnh khẩn **Khóa ngay (`< 5s`)** / **Mở khóa**. Cuối cùng demo nút **"Xóa toàn bộ dữ liệu của con tôi"** xóa sạch lịch sử/cache trên cả Server và Agent (vẫn giữ nguyên ghép đôi thiết bị). |
| **05:30 – 06:00** | 7. Kết quả Test & Kết thúc | Hiển thị màn hình chạy `pytest tests/ -v` (157/157 PASS) và tổng kết. |

## Kiểm tra trước khi xuất `demo/video.mp4`
- [ ] Thời lượng nằm trong khoảng **5–7 phút**.
- [ ] Âm thanh rõ ràng hoặc có phụ đề tiếng Việt dễ đọc.
- [ ] Đặt file thành phẩm tại `demo/video.mp4`.
