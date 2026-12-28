# TODO & Phân Công Công Việc (Nhóm 3 Sinh Viên — 6 Tuần)

> **Quy tắc chung:** Mọi thay đổi API/Schema phải đối chiếu [TECH_CONTRACT.md](TECH_CONTRACT.md). Không hiện thực tính năng trong danh mục cấm (ẩn tiến trình/rootkit, đọc nội dung tin nhắn/email/tài liệu, keylogger, screenshot, thử nghiệm domain người lớn thật).

## Tóm tắt Phân công & Đánh giá Đóng góp
| Thành viên | Họ và tên | Vai trò chính | Phụ trách chính | % Đóng góp (Chốt tuần 6) |
| :--- | :--- | :--- | :--- | :---: |
| **Thành viên 1 (Leader)** | Vương Thành Phát (`25122034`) | Agent Core & Hệ thống/Mạng | `/agent/src/*` (trừ `tray_ui.py`), Phụ lục M1–M6 (`BaoCaoKyThuatMang.pdf`) | `100%` |
| **Thành viên 2** | Ngô Hoàng Bảo Thạch (`25122040`) | Backend Server & Bảo mật | `/server/*`, Cloudflare Tunnel, `THREATMODEL.md`, `PRIVACY.md`, Seed 200+ & 60 domain | `100%` |
| **Thành viên 3** | Nguyễn Xuân Hoàng (`25122021`) | Tray UI, Dashboard & QA | `/agent/src/tray_ui.py`, `/dashboard/*`, `/tests/*`, `README.md`, `video.mp4` | `100%` |

---

## Phần 1 — Thành viên 1 (Leader): Agent Core, Windows Service & Kỹ thuật Mạng

### Nền tảng Windows Service & Kết nối Server
- [x] Thiết lập Git repo, quy ước nhánh (`main`, `feat/...`) và review PR chéo; chốt [TECH_CONTRACT.md](TECH_CONTRACT.md).
- [x] Sinh Root CA tự ký cho môi trường lab và chia sẻ chứng chỉ công khai để cấu hình TLS 1.2+ & **certificate pinning** trong `sync_client.py`.
- [x] Hiện thực `service.py`: chạy dưới quyền `LocalSystem` bằng `pywin32`, cấu hình Service Recovery Options (tự khởi động lại qua SCM).
- [x] Hiện thực `local_store.py`: lưu cache chính sách + hàng đợi sự kiện bằng SQLite trong `C:\ProgramData\OGK-Agent`, thiết lập ACL chỉ `SYSTEM` và `Administrators` được ghi.
- [x] Hiện thực luồng `Enrollment` (mã 8 ký tự + device fingerprint) và `Heartbeat` 60 giây trong `sync_client.py`.
- [x] Thiết lập kênh IPC cục bộ (`Named Pipe` hoặc `127.0.0.1` + token cục bộ) giữa Service (`SYSTEM`) và `tray_ui.py` (User).
- [x] Kiểm tra điều kiện chống lạm dụng: nếu `Tray UI` không thể hiển thị biểu tượng khay hệ thống thì Service tự dừng.

### Thực thi Chính sách (DNS, App, Screen-time & Offline)
- [x] Hiện thực `policy_enforcer.py`: xác minh phiên bản và chữ ký HMAC của policy từ Server; từ chối nếu policy bị sửa đổi.
- [x] Hiện thực `dns_proxy.py` tại `127.0.0.1:53`:
  - [x] Chặn tên miền và toàn bộ tên miền con theo 6 nhóm phân loại (mặc định cho nhóm 6–11 tuổi).
  - [x] Cưỡng chế SafeSearch bằng bản ghi DNS (`forcesafesearch`).
  - [x] Bảo vệ danh sách miễn chặn vĩnh viễn NT6 (cổng trường học, Tổng đài 111, dịch vụ cứu hộ khẩn cấp).
  - [x] Đối phó DoH (chặn danh sách điểm cuối DoH phổ biến, trả `NXDOMAIN` cho tên miền canary) & xử lý đổi DNS thủ công (NÊN CÓ).
- [x] Hiện thực `app_controller.py`: kiểm soát danh sách app cho phép/chặn theo tên tiến trình **kèm SHA-256** (đổi tên `.exe` vẫn bắt được); kill tiến trình và gửi thông báo giải thích lý do sang Tray UI (NT4).
- [x] Hiện thực `screen_time.py`:
  - [x] Đếm thời gian sử dụng thực (bỏ qua khi máy khóa hoặc idle > 5 phút; sai số ≤ ±30 giây/giờ).
  - [x] Áp dụng hạn mức ngày (ngày thường/cuối tuần) & lịch tuần `7×48` (khóa trong 5 giây ngoài khung giờ, vẫn cho phép cuộc gọi khẩn cấp OS).
  - [x] Cảnh báo trước 10, 5, 1 phút + khoảng ân hạn 60 giây.
  - [x] Chống chỉnh đồng hồ hệ thống bằng **monotonic clock** + đối chiếu giờ server mỗi heartbeat (M6).
- [x] Hiện thực WebSocket client nhận lệnh khẩn (`< 5s`: khóa ngay, mở khóa, cộng 15 phút, xóa cache cục bộ).
- [x] Hiện thực chế độ ngoại tuyến: áp chính sách cache, đệm sự kiện, đồng bộ theo lô có `idempotency_key`; chốt & cài đặt hành vi hết hạn (`fail-open` hoặc `fail-closed` sau N ngày).

### Thực nghiệm M1–M6 & Báo cáo Kỹ thuật Mạng
- [x] **M1:** Vẽ sơ đồ luồng gói tin khi mở trang bị chặn + chụp ảnh Wireshark/tcpdump truy vấn & phản hồi.
- [x] **M2:** Lập bảng so sánh 4 phương án chặn (`hosts`, `DNS proxy cục bộ`, `proxy HTTP(S)`, `WFP`) theo 5 tiêu chí và giải thích lý do chọn.
- [x] **M3:** Thực nghiệm & ghi kết quả tối thiểu 7 kỹ thuật vượt rào (đổi DNS, DoH, DoT, VPN/proxy, truy cập IP, Safe Mode, boot USB, tài khoản Windows khác, kill process).
- [x] **M4:** Đo hiệu năng tối thiểu **30 mẫu/phép đo** (CPU/RAM rảnh & cao điểm; độ trễ DNS p50/p95 có và không có agent; độ trễ áp dụng policy từ dashboard).
- [x] **M5:** Kiểm thử 3 kịch bản chịu lỗi (mất mạng, server ngừng, agent bị kill) và ghi nhận thời gian phục hồi.
- [x] **M6:** Tài liệu hóa cơ chế đồng bộ thời gian & ngưỡng cảnh báo lệch đồng hồ.
- [x] Xuất `docs/BaoCaoKyThuatMang.pdf` từ LaTeX (`docs/latex/network_report/main.tex`, đối chiếu [NETWORK_REPORT_NOTES.md](NETWORK_REPORT_NOTES.md)) và viết phần Agent trong báo cáo chính (`docs/latex/main_report/main.tex`).

---

## Phần 2 — Thành viên 2: Backend Server, Bảo mật & Dữ liệu

### Khung FastAPI, CSDL & Xác thực
- [x] Thiết lập `server/app/config.py` (đọc khóa từ biến môi trường, không hardcode) và `database.py` (SQLAlchemy + SQLite chế độ `WAL` + thư mục `migrations/`).
- [x] Thiết kế `models.py`: hỗ trợ mô hình `1 phụ huynh : n trẻ : m thiết bị`, bảng chính sách, sự kiện (đúng 7 trường lược đồ F3), yêu cầu của trẻ, thiết bị & nhật ký kiểm toán (`audit_logs`).
- [x] Hiện thực `security.py` & `routers/auth.py`:
  - [x] Băm mật khẩu bằng **Argon2id** hoặc **scrypt**, tối thiểu 10 ký tự.
  - [x] Khóa tạm 15 phút sau 5 lần đăng nhập sai; rate limit theo IP.
  - [x] Phiên làm việc: Cookie `HttpOnly`, `Secure`, `SameSite=Lax`, hạn 12 giờ, đăng xuất hủy phiên phía server, chống **CSRF** cho mọi thao tác ghi.
  - [x] Phân quyền 3 vai trò (`parent`, `child-view`, `admin`) và kiểm tra quyền sở hữu ở tầng truy vấn chống **IDOR**.

### API Đồng bộ, Mã hóa, Audit & Dữ liệu mẫu
- [x] Hiện thực `routers/enroll.py`: tạo mã ghép 8 ký tự (hạn 10 phút), xác nhận ghép đôi (ghi nhận sự đồng ý của cha mẹ), cấp `access_token` (15 phút) + `refresh_token`, hỗ trợ thu hồi khi gỡ thiết bị.
- [x] Hiện thực `routers/policy.py`: CRUD chính sách, tự tăng `policy_version`, ký toàn vẹn bằng **HMAC** trước khi phát hành.
- [x] Hiện thực `routers/events.py`: nhận `/heartbeat` (60s), trả `latest_policy_version` + `server_utc_ts` + lệnh chờ; nhận lô `/events` có chống trùng (`idempotency_key`).
- [x] Hiện thực `routers/commands.py`: WebSocket đẩy lệnh khẩn (khóa ngay, mở khóa, +15 phút, xóa dữ liệu) với độ trễ `< 5 giây`.
- [x] Hiện thực `routers/reports.py` & `routers/audit.py`:
  - [x] Tổng hợp báo cáo ngày/tuần, top 10 app/domain, số lần chặn, danh sách yêu cầu của trẻ.
  - [x] Ghi **Audit Log** đầy đủ (ai, lúc nào, IP, giá trị cũ và mới) và mở endpoint cho vai trò `child-view` xem (NT5).
  - [x] Mã hóa trường nhạy cảm trong DB bằng **AES-GCM**; băm bí mật thiết bị.
  - [x] Tác vụ định kỳ tự động xóa dữ liệu quá **90 ngày** & API **"Xóa toàn bộ dữ liệu của con tôi"** (xóa trên server + đẩy lệnh xóa cache agent).
- [x] Hoàn thiện `server/seed/`:
  - [x] `seed_data.py` tạo tài khoản demo (`parent`, `child-view`, `admin`) và dữ liệu mẫu.
  - [x] `domain_categories.csv`: tối thiểu **200 mục** thuộc 6 nhóm + chính sách mặc định trẻ 6–11 tuổi.
  - [x] `test_domains.csv`: bộ 60 tên miền kiểm thử an toàn theo Phụ lục (20 giáo dục, 10 giải trí, 8 MXH, 7 game, 5 DoH, 10 mô phỏng trung tính — **tuyệt đối không dùng tên miền người lớn thật**).

### Tài liệu Bảo mật & Pháp lý
- [x] Hoàn thiện [THREATMODEL.md](THREATMODEL.md): bảng STRIDE tối thiểu 8 mối đe dọa (có kịch bản *trẻ tấn công* và *stalkerware*) + kiểm tra checklist OWASP ASVS.
- [x] Hoàn thiện [PRIVACY.md](PRIVACY.md): rà soát từng trường dữ liệu ↔ mục đích ↔ thời hạn ↔ người xem và trau chuốt phiên bản dành cho trẻ cấp 1.
- [x] Viết phần Server, Bảo mật & Vận dụng pháp lý (NĐ 13/2023, Luật Trẻ em/ANM) bằng LaTeX trong `docs/latex/main_report/main.tex`.

---

## Phần 3 — Thành viên 3: Tray UI, Dashboard Phụ huynh & QA/Demo

### Tray UI cho Trẻ (`agent/src/tray_ui.py`)
- [x] Giao diện khay hệ thống chạy ở quyền user, luôn hiển thị icon khi agent chạy và hiện thông báo khi khởi động (NT1).
- [x] Kết nối IPC với Agent Service để đồng bộ trạng thái thời gian còn lại và gửi heartbeat xác nhận icon đang hiển thị.
- [x] Hiển thị cảnh báo khi còn **10, 5, 1 phút** và thông báo khoảng ân hạn 60 giây để trẻ lưu bài.
- [x] Cửa sổ giải thích rõ lý do & người đặt luật khi bị chặn ứng dụng hoặc trang web (NT4 — không im lặng hay giả lỗi mạng).
- [x] Nút **"Xin thêm giờ"** và **"Em nghĩ trang này bị chặn nhầm"** gửi yêu cầu lên Server và hiển thị phản hồi từ phụ huynh (NT3).
- [x] Màn hình **"Ứng dụng này ghi nhận gì về em"** (ngôn ngữ cấp 1 - NT1) và **"Hôm nay em đã dùng gì"** (cùng bộ dữ liệu với phụ huynh + nhật ký thay đổi luật - NT5).
- [x] *(NÊN CÓ)* Luồng gỡ cài đặt hợp pháp: nhập mật khẩu phụ huynh trên máy trẻ và ghi sự kiện gỡ.

### Dashboard Phụ huynh & Màn hình Trẻ (`/dashboard`)
- [x] Thiết kế giao diện dùng **Jinja2 + Vanilla JS** (không phụ thuộc CDN ngoài), đảm bảo hiển thị tốt trên **trình duyệt điện thoại** (responsive).
- [x] Trang đăng nhập/đăng xuất (gửi kèm CSRF token) và phân biệt chế độ `parent` / `child-view`.
- [x] Quản lý `1 phụ huynh : n trẻ : m thiết bị`, tạo mã ghép đôi 8 ký tự (hạn 10 phút) và thu hồi thiết bị.
- [x] Trang cấu hình chính sách: hạn mức ngày thường/cuối tuần, ma trận lịch tuần `7×48` (30 phút/ô), danh sách ứng dụng (SHA-256) & 6 nhóm tên miền, nút lệnh khẩn (khóa ngay, mở khóa, +15 phút).
- [x] Trang duyệt yêu cầu của trẻ (*Xin thêm giờ*, *Chặn nhầm*).
- [x] Trang báo cáo: biểu đồ thời lượng ngày/tuần, top 10 ứng dụng, top 10 tên miền, số lần bị chặn, xem Audit Log, nút **"Xóa toàn bộ dữ liệu của con tôi"**.
- [x] *(NÊN CÓ)* Tính năng xuất báo cáo tuần ra PDF hoặc CSV.

### Kiểm thử Tự động, Máy sạch & Video Demo
- [x] Viết bộ kiểm thử trong `tests/unit/` (**tối thiểu 15 unit test**): đếm giờ/idle, monotonic clock, HMAC policy, SHA-256 app check, lọc DNS & subdomain, whitelist NT6, SafeSearch, phân quyền chống IDOR, v.v.
- [x] Viết bộ kiểm thử trong `tests/integration/` (**tối thiểu 5 kịch bản tích hợp**): Enrollment, Heartbeat + Policy sync `< 60s`, WebSocket lệnh khẩn `< 5s`, Offline cache + idempotency sync, Xóa dữ liệu toàn phần trên cả Server và Agent.
- [ ] Chạy toàn bộ test và lưu ảnh chụp kết quả vào `tests/screenshots/`.
- [ ] Kiểm thử cài đặt theo đúng [README.md](../README.md) và [README_SERVICE.md](../agent/README_SERVICE.md) trên **máy ảo Windows 10/11 sạch** (đo thời gian thực tế đảm bảo **≤ 15 phút**, kiểm tra chạy bằng tài khoản trẻ không có quyền `Administrators`).
- [ ] Quay và dựng `/demo/video.mp4` (**5–7 phút**, có phụ đề hoặc thuyết minh tiếng Việt, thể hiện đủ cảnh báo 10/5/1p, chặn app đổi tên, SafeSearch, nút xin thêm giờ, dashboard mobile).
- [x] Viết phần UI/Dashboard & Kiểm thử bằng LaTeX trong `docs/latex/main_report/main.tex`.

---

## Việc Chung Cả Nhóm
- [ ] Cập nhật đầy đủ bảng [AI_USAGE.md](AI_USAGE.md) xuyên suốt 6 tuần (ghi rõ ai dùng, phần nào, đã kiểm chứng ra sao).
- [ ] Hoàn thiện báo cáo chính bằng LaTeX (`docs/latex/main_report/main.tex`, độ dài **20–30 trang**, có bảng phân công & tự đánh giá `% đóng góp`); biên dịch ra PDF và xuất/chuyển sang `docs/BaoCao.docx` (nếu giảng viên yêu cầu đúng định dạng `.docx`) hoặc nộp kèm PDF theo xác nhận của giảng viên.
- [ ] Kiểm tra chéo danh sách nộp bài trước khi đóng gói: `/agent`, `/server`, `/dashboard`, `/tests`, `/docs/BaoCao.docx` (hoặc bản PDF từ LaTeX theo quy định lớp), `/docs/BaoCaoKyThuatMang.pdf`, `/docs/PRIVACY.md`, `/docs/THREATMODEL.md`, `/docs/AI_USAGE.md`, `/demo/video.mp4`, `/README.md`.
- [ ] **Tập vấn đáp cá nhân chéo cả 3 người:** Đảm bảo cả 3 thành viên đều nắm vững kiến trúc tổng thể, luồng gói tin DNS M1, lý do chọn phương án M2, các bypass M3, bảo mật F5 và khung pháp lý Việt Nam.
