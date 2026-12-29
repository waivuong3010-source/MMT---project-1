# Chính sách Quyền riêng tư & Dữ liệu (PRIVACY.md)

> Tuân thủ nguyên tắc **NT2 (Tối thiểu dữ liệu)**, **NT5 (Minh bạch hai chiều)**, **F3**, Luật Bảo vệ dữ liệu cá nhân số 91/2025/QH15 và Nghị định 356/2025/NĐ-CP.
> *Quy tắc: trường dữ liệu nào không giải thích được mục đích thì đã bị loại khỏi lược đồ.*
> Mã nguồn tham chiếu: `server/app/models.py` (bảng), `server/app/services.py` (`minimize_subject`, `purge_expired`, `wipe_child_activity`).

## Phần A — Bảng kiểm soát dữ liệu (Dành cho Phụ huynh & Kiểm toán kỹ thuật)

### A.1. Sự kiện sử dụng (`events`) — đúng 7 trường của lược đồ F3

| Trường | Mục đích | Thời hạn lưu | Ai được xem? | Ghi chú bảo mật / tối thiểu hóa |
| :--- | :--- | :--- | :--- | :--- |
| `ts` | Thống kê theo ngày/tuần, xác định thời điểm chặn | 90 ngày (tự xóa) | Phụ huynh, Trẻ (`child-view`), Admin | Lưu UTC; Agent dùng đồng hồ đơn điệu + giờ server |
| `device_id` | Biết sự kiện đến từ máy nào khi 1 trẻ có nhiều máy | 90 ngày | Phụ huynh, Admin | Lấy từ token, **không** tin giá trị client gửi |
| `child_id` | Gắn sự kiện với đúng hồ sơ trẻ | 90 ngày | Phụ huynh, Trẻ, Admin | Lấy từ token; kiểm tra sở hữu chống IDOR |
| `type` | Phân biệt `app_start`, `blocked_domain`, `unlock_request`… | 90 ngày | Phụ huynh, Trẻ, Admin | Enum cố định 9 giá trị, CSDL có CHECK constraint |
| `subject` | Top 10 app / tên miền, giải thích lý do chặn | 90 ngày | Phụ huynh, Trẻ, Admin | **Chỉ** tên tệp `.exe` (bỏ đường dẫn chứa tên người dùng) hoặc **tên miền cấp hai** (server tự rút gọn kể cả khi agent lỡ gửi URL đầy đủ) |
| `duration_sec` | Tính thời lượng từng ứng dụng | 90 ngày | Phụ huynh, Trẻ, Admin | Không tính khi máy khóa / idle > 5 phút |
| `policy_id` | Cho biết luật nào đã áp dụng (NT4) | 90 ngày | Phụ huynh, Trẻ, Admin | Chính sách ký HMAC |
| `idempotency_key` *(kỹ thuật)* | Chống đếm trùng khi đồng bộ lại sau ngoại tuyến | Như sự kiện | Không hiển thị | UUID ngẫu nhiên, không chứa thông tin cá nhân |

Server **từ chối** (HTTP 422) mọi trường ngoài danh sách trên (ví dụ `url`, `window_title`, `keystrokes`).

### A.2. Dữ liệu khác trên OGK-Server

| Dữ liệu | Mục đích | Thời hạn lưu | Ai được xem? | Bảo vệ |
| :--- | :--- | :--- | :--- | :--- |
| Tên đăng nhập, băm mật khẩu phụ huynh & bí mật TOTP (`totp_secret_enc`, `totp_pending_secret_enc`, `totp_last_step`) | Đăng nhập dashboard & xác thực 2 yếu tố (F5) chống replay | Đến khi xóa tài khoản / tắt 2FA | Không ai đọc được mật khẩu | Argon2id; khóa 15 phút sau 5 lần sai; bí mật TOTP mã hóa **AES-256-GCM** (AAD `user.totp`); không cho phát lại cùng mã 30s |
| Nhiệm vụ thưởng giờ (`reward_tasks`: tiêu đề, phút thưởng, lời nhắn) | Cơ chế thưởng giờ khi hoàn thành nhiệm vụ (F1) | 90 ngày (tự xóa) hoặc khi bấm *Xóa toàn bộ* | Phụ huynh, Trẻ (`child-view`), Admin | Tiêu đề & lời nhắn mã hóa **AES-256-GCM** (`reward.*`) |
| Quy tắc lọc đường dẫn URL (`blocked_url_paths`) | Proxy HTTP/HTTPS cục bộ chặn đường dẫn cụ thể (F2) | Bản chính sách hiện hành | Phụ huynh, Trẻ (NT5) | **Không** lưu URL/path bị truy cập vào `events` — vẫn chỉ ghi tên miền cấp hai (NT2) |
| Trạng thái tạm nghỉ 2 giờ (`parent_pause_until`) & nhắc nghỉ mắt (`eye_break_enabled`) | Tạm dừng kiểm soát minh bạch (F4) & nhắc 20-20-20 (F3) | Bản chính sách hiện hành | Phụ huynh, Trẻ (NT1, NT5) | Ký HMAC; hiển thị rõ trên `child-view` và Tray UI khi đang tạm nghỉ |
| Tên hiển thị của trẻ (`display_name_enc`) | Phân biệt các con trên dashboard | Đến khi xóa hồ sơ | Phụ huynh, Trẻ | **AES-256-GCM**; không cần họ tên đầy đủ, ngày sinh, trường học |
| Nhóm tuổi (`age_group`) | Chọn chính sách mặc định (6–11…) | Đến khi xóa hồ sơ | Phụ huynh, Trẻ | Chỉ nhóm tuổi, không lưu ngày sinh |
| Thiết bị: tên máy, băm fingerprint, mốc ghép đôi, người & IP đồng ý | Xác thực máy; **bằng chứng sự đồng ý của cha mẹ** (Điều 24 Luật 91/2025/QH15) | Đến khi gỡ thiết bị/xóa hồ sơ | Phụ huynh, Admin | Fingerprint chỉ lưu HMAC-SHA256 + pepper |
| Trạng thái heartbeat (giờ đã dùng hôm nay, đang khóa, lệch đồng hồ) | Hiển thị thời gian còn lại, phát hiện chỉnh giờ (M6) | Ghi đè mỗi 60 s | Phụ huynh, Trẻ | — |
| Tổng thời lượng theo ngày (`daily_usage`) | Biểu đồ ngày/tuần | 90 ngày | Phụ huynh, Trẻ | Số liệu tổng hợp, không phải dữ liệu thô |
| Tổng thời lượng theo nhóm ứng dụng (`daily_app_group_usage`) | Bộ đếm độc lập Học tập / Trò chơi (F1 NÊN CÓ) | 90 ngày | Phụ huynh, Trẻ | Chỉ lưu `group_id` và tổng giây, không lưu tiêu đề cửa sổ |
| Yêu cầu của trẻ: loại, số phút, tên miền, **lý do**, phản hồi | NT3 — trẻ có tiếng nói, phụ huynh trả lời | 90 ngày | Phụ huynh, Trẻ | Lý do & lời nhắn **AES-256-GCM**; giới hạn 300 ký tự |
| Chính sách (quota, lịch, danh sách chặn) | Thực thi luật trên máy trẻ | Bản hiện hành | Phụ huynh, Trẻ (NT5) | Ký HMAC-SHA256, có phiên bản |
| Nhật ký kiểm toán (ai, lúc nào, IP, cũ → mới, `prev_hash`, `entry_hash`) | Minh bạch & chống chối bỏ, nối chuỗi băm SHA-256 (F4, F5, NT5) | **365 ngày** (dài hơn sự kiện vì ghi hành động của *phụ huynh*); khi dọn bản ghi cũ, lưu điểm neo HMAC (`audit_pruned_anchor`) trong `system_meta` | Phụ huynh; Trẻ (không thấy IP); Admin | Không ghi mật khẩu/token/bí mật TOTP; kiểm chứng toàn vẹn qua `GET /audit/verify` |
| Phiên đăng nhập, token thiết bị, mã ghép đôi | Xác thực | Tự xóa khi hết hạn (12 giờ / 15 phút–30 ngày / 10 phút) | Không ai | Chỉ lưu SHA-256 / HMAC |

### Dữ liệu CAM KẾT KHÔNG THU THẬP
- Nội dung tin nhắn, email, tài liệu cá nhân; nội dung gõ phím; ảnh chụp màn hình.
- URL đầy đủ (đường dẫn, query string), tiêu đề cửa sổ trình duyệt/ứng dụng.
- Vị trí địa lý, danh bạ, micro/camera.
- Không gửi dữ liệu hành vi, quảng cáo hay phân tích (analytics/telemetry) tới bất kỳ dịch vụ bên thứ ba nào. *(Lưu ý kỹ thuật minh bạch: các truy vấn tên miền được phép truy cập sẽ được chuyển tiếp tới máy chủ DNS thượng nguồn `8.8.8.8` — có thể đổi qua biến `OGK_UPSTREAM_DNS` — để phân giải địa chỉ IP; ngoài ra, khi bật tùy chọn mở công khai qua Cloudflare Tunnel để demo đa thiết bị, kết nối TLS kết thúc tại Cloudflare Edge trước khi đi qua đường hầm về OGK-Server cục bộ.)*

### Quyền xóa dữ liệu
- **Tự động:** tác vụ nền chạy mỗi 6 giờ xóa sự kiện, tổng thời lượng, yêu cầu của trẻ quá **90 ngày**, audit log quá 365 ngày, và mọi phiên/token/mã ghép hết hạn.
- **Theo yêu cầu:** nút **"Xóa toàn bộ dữ liệu của con tôi"** xóa ngay sự kiện, tổng thời lượng, yêu cầu và nhiệm vụ thưởng giờ của trẻ trên **OGK-Server**, đồng thời gửi lệnh `WIPE_LOCAL_DATA` để xóa sạch lịch sử hoạt động và cache chính sách trên **OGK-Agent** (qua WebSocket, hoặc ở heartbeat kế tiếp nếu máy đang tắt) mà **vẫn giữ nguyên trạng thái ghép đôi thiết bị** (không buộc phụ huynh ghép đôi lại). Hồ sơ, thiết bị và chính sách (cấu hình của phụ huynh) được giữ lại; một dòng audit ghi nhận việc xóa (chỉ số lượng, không chứa dữ liệu của trẻ).

### Cơ sở pháp lý (tóm tắt)
- **Luật Bảo vệ dữ liệu cá nhân số 91/2025/QH15 (Điều 24) & Nghị định 356/2025/NĐ-CP** *(có hiệu lực từ 01/01/2026, kế thừa và thay thế Nghị định 13/2023/NĐ-CP)*: người đại diện theo pháp luật (cha, mẹ/người giám hộ) thực hiện quyền đối với dữ liệu cá nhân của trẻ em → bước ghép đôi bắt buộc phụ huynh đăng nhập, tạo mã 1 lần và hệ thống ghi nhận bằng chứng đồng ý (ai, lúc nào, IP). Khoản 2 Điều 24 quy định việc xử lý nhằm công bố, tiết lộ thông tin riêng tư của trẻ từ đủ 7 tuổi phải có sự đồng ý của cả trẻ và người đại diện → OGK không công khai dữ liệu ra ngoài, phát thông báo minh bạch khi Tray UI khởi động và cung cấp sẵn màn hình *"Ứng dụng này ghi nhận gì về em?"* (ngôn ngữ học sinh cấp 1) trong menu khay hệ thống / tab Child App để trẻ đọc hiểu bất cứ lúc nào (bước ghi nhận xác nhận đồng ý riêng của trẻ trên giao diện được ghi nhận là hạng mục nâng cấp). Áp dụng đầy đủ nguyên tắc giới hạn mục đích, tối thiểu hóa, giới hạn thời hạn lưu trữ và quyền ngừng xử lý/xóa dữ liệu (Khoản 3 Điều 24).
- **Luật Trẻ em 2016 (Điều 21, 33, 54):** quyền bí mật đời sống riêng tư của trẻ, quyền được bảo vệ trên môi trường mạng → trẻ luôn được biết mình đang được hỗ trợ (NT1) và xem cùng dữ liệu với phụ huynh (NT5).
- **Luật An ninh mạng số 116/2025/QH15 (Điều 16, Điều 35)** *(có hiệu lực từ 01/07/2026, thay thế Luật An ninh mạng 2018)*: phòng, chống xâm hại trẻ em trên không gian mạng, trách nhiệm giám sát của cha mẹ và biện pháp kỹ thuật ngăn chặn nội dung độc hại → lọc DNS theo 6 nhóm, cưỡng chế SafeSearch và danh sách miễn chặn vĩnh viễn Tổng đài 111 & cổng giáo dục (NT6).

---

## Phần B — Phiên bản dành cho trẻ đọc ("Ứng dụng này ghi nhận gì về em?")

> *Yêu cầu NT1: Viết bằng ngôn ngữ thân thiện, dễ hiểu cho học sinh cấp 1.*

Chào em! Ứng dụng này được cài đặt với sự đồng ý của ba mẹ để giúp em sử dụng máy tính **an toàn** và **đúng giờ**.

1. **Ứng dụng ghi nhận những gì?**
   - Tên phần mềm em mở (ví dụ: phần mềm học tập, trò chơi) và em dùng trong bao lâu.
   - Tên trang web chính em ghé thăm (ví dụ: `olm.vn`), **không** xem em đọc hay viết gì trên trang đó.
   - Các lần em bấm nút **"Xin thêm giờ"** hoặc **"Em nghĩ trang này bị chặn nhầm"** và lời em viết kèm (lời này được khóa lại bằng mật mã, chỉ ba mẹ đọc được).
2. **Ứng dụng KHÔNG BAO GIỜ làm gì?**
   - Không đọc tin nhắn, bài tập hay mật khẩu của em.
   - Không chụp ảnh màn hình hay ghi lại phím em bấm.
   - Không gửi thông tin của em cho người lạ hay công ty quảng cáo.
   - Không chạy lén lút: em luôn thấy biểu tượng của ứng dụng ở góc màn hình.
3. **Thông tin được giữ bao lâu?**
   - Khoảng **3 tháng** (90 ngày). Sau đó máy tự xóa. Ba mẹ cũng có thể bấm nút để xóa hết bất cứ lúc nào.
4. **Quyền của em:**
   - Em có thể mở màn hình **"Hôm nay em đã dùng gì"** để xem lại thời gian dùng máy giống hệt như ba mẹ xem.
   - Em có thể xem ba mẹ đã thay đổi quy định gì và khi nào.
   - Nếu em thấy một trang học bị chặn nhầm, hãy bấm nút báo cho ba mẹ — ba mẹ sẽ trả lời em.
   - Các trang học tập của trường và tổng đài hỗ trợ khẩn cấp (**111**) luôn luôn mở để bảo vệ em.
