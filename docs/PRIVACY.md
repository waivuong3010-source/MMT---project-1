# Chính sách Quyền riêng tư & Dữ liệu (PRIVACY.md)

> Tuân thủ nguyên tắc **NT2 (Tối thiểu dữ liệu)**, **NT5 (Minh bạch hai chiều)** và **F3**.
> *Lưu ý: Mọi trường dữ liệu không giải thích được mục đích bắt buộc phải loại khỏi lược đồ.*

## Phần A — Bảng kiểm soát dữ liệu (Dành cho Phụ huynh & Kiểm toán kỹ thuật)

| Trường / Loại dữ liệu | Mục đích thu thập | Thời hạn lưu trữ | Ai được xem? | Ghi chú bảo mật |
| :--- | :--- | :--- | :--- | :--- |
| `ts` (Dấu thời gian) | Xác định thời điểm sự kiện để thống kê theo ngày/tuần | 90 ngày (tự động xóa) | Phụ huynh, Trẻ (`child-view`) | Đồng bộ chuẩn UTC + monotonic clock |
| `device_id` | Định danh thiết bị đã ghép đôi hợp lệ | Đến khi gỡ thiết bị / xóa dữ liệu | Phụ huynh, Admin hệ thống | Kèm device fingerprint được băm |
| `child_id` | Gắn sự kiện với hồ sơ trẻ tương ứng | Đến khi xóa hồ sơ / dữ liệu | Phụ huynh, Trẻ (`child-view`) | Kiểm tra quyền sở hữu chống IDOR |
| `type` (Loại sự kiện) | Phân biệt `app_start`, `blocked_domain`, `unlock_request`, v.v. | 90 ngày | Phụ huynh, Trẻ (`child-view`) | Thuộc tập enum cố định |
| `subject` (Tên app / Tên miền cấp 2) | Thống kê sử dụng và báo cáo chặn (chỉ tên miền cấp 2, không lưu URL đầy đủ) | 90 ngày | Phụ huynh, Trẻ (`child-view`) | Không lưu đường dẫn URL, tiêu đề cửa sổ |
| `duration_sec` | Tính hạn mức thời gian sử dụng hằng ngày | 90 ngày | Phụ huynh, Trẻ (`child-view`) | Không tính khi máy khóa / idle > 5 phút |
| `policy_id` | Giải thích luật nào đã áp dụng khi chặn (NT4) | 90 ngày | Phụ huynh, Trẻ (`child-view`) | Kèm chữ ký/HMAC chống sửa đổi |

### Dữ liệu CAM KẾT KHÔNG THU THẬP
- Nội dung tin nhắn, email, tài liệu cá nhân.
- URL đầy đủ (query string, path chi tiết), tiêu đề cửa sổ trình duyệt/ứng dụng.
- Nội dung gõ phím (keystroke) hoặc ảnh chụp màn hình (screenshot).

### Quyền xóa dữ liệu
- Tự động xóa dữ liệu sự kiện quá **90 ngày**.
- Nút **"Xóa toàn bộ dữ liệu của con tôi"** xóa đồng thời trên **OGK-Server** và bộ nhớ đệm cục bộ trên **OGK-Agent**.

---

## Phần B — Phiên bản dành cho trẻ đọc ("Ứng dụng này ghi nhận gì về em?")

> *Yêu cầu NT1: Viết bằng ngôn ngữ thân thiện, dễ hiểu cho học sinh cấp 1.*

Chào em! Ứng dụng này được cài đặt với sự đồng ý của ba mẹ để giúp em sử dụng máy tính **an toàn** và **đúng giờ**.

1. **Ứng dụng ghi nhận những gì?**
   - Tên phần mềm em mở (ví dụ: phần mềm học tập, trò chơi) và em dùng trong bao lâu.
   - Tên trang web chính em ghé thăm (ví dụ: `truonghoc.edu.vn`), **không** xem em đọc hay viết gì trên trang đó.
   - Các lần em bấm nút **"Xin thêm giờ"** hoặc **"Em nghĩ trang này bị chặn nhầm"**.
2. **Ứng dụng KHÔNG BAO GIỜ làm gì?**
   - Không đọc tin nhắn, bài tập hay mật khẩu của em.
   - Không chụp ảnh màn hình hay ghi lại phím em bấm.
   - Không chạy lén lút: em luôn thấy biểu tượng của ứng dụng ở góc màn hình.
3. **Quyền của em:**
   - Em có thể mở màn hình **"Hôm nay em đã dùng gì"** để xem lại thời gian dùng máy giống hệt như ba mẹ xem.
   - Em có thể xem ba mẹ đã thay đổi quy định gì và khi nào.
   - Các trang học tập của trường và tổng đài hỗ trợ khẩn cấp (**111**) luôn luôn mở để bảo vệ em.
