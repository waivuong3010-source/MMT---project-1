# AGENT_3.md — Kế hoạch & Danh sách Công việc Thành viên 3

> **Vai trò:** Tray UI, Dashboard Phụ huynh & Màn hình Trẻ, Kiểm thử tự động (QA), Cài đặt máy sạch, Video Demo & Tài liệu phần UI/Testing.
> **Tài liệu tham chiếu bắt buộc:**
> - [docs/TODO.md](../docs/TODO.md) (Phân công tổng thể)
> - [docs/TECH_CONTRACT.md](../docs/TECH_CONTRACT.md) (API, Schema sự kiện F3, Policy JSON, IPC)
> - [docs/PRIVACY.md](../docs/PRIVACY.md) (Nguyên tắc NT1, NT2, NT5 & văn bản cho trẻ cấp 1)
> - [dashboard/README.md](../dashboard/README.md), [tests/README.md](../tests/README.md), [demo/README.md](../demo/README.md), [README.md](../README.md)

---

## 0. Tổng quan Hiện trạng Repo & Phạm vi Sở hữu

Hiện tại repo mới chỉ ở mức khung khởi tạo (`chore: initialize OGK project structure...`), toàn bộ code Python/HTML/JS và test đều đang là file stub hoặc `.gitkeep`.

### Phạm vi file thuộc Thành viên 3
| Khu vực | Đường dẫn | Mô tả |
| :--- | :--- | :--- |
| Tray UI | `agent/src/tray_ui.py` | Ứng dụng khay hệ thống chạy ở User Session (`pystray`, `Pillow`, GUI `tkinter`/nhẹ) |
| Dashboard Web | `dashboard/templates/`, `dashboard/static/css/`, `dashboard/static/js/` | Giao diện Phụ huynh & Màn hình Trẻ (`child-view`), tích hợp qua FastAPI/Jinja2 + HTMX |
| Kiểm thử | `tests/unit/`, `tests/integration/`, `tests/screenshots/` | `>= 15` unit tests, `>= 5` integration tests, ảnh chụp kết quả |
| Tài liệu cài đặt | `README.md` (phối hợp `agent/README_SERVICE.md`) | Đảm bảo cài sạch trên Windows 10/11 trong `<= 15 phút` |
| Video Demo | `demo/video.mp4` | Video 5–7 phút, có phụ đề/thuyết minh tiếng Việt |
| Báo cáo LaTeX | `docs/latex/main_report/chapter5.tex`, `chapter6.tex` | Chương 5 (Giao diện Minh bạch & Dashboard) & phần Kiểm thử trong Chương 6 |
| Khai báo chung | `docs/AI_USAGE.md`, `docs/TODO.md` | Cập nhật bảng sử dụng AI & tiến độ của Thành viên 3 |

### Quy tắc cấm (tuyệt đối không vi phạm)
- Không ẩn tiến trình / ẩn icon khay hệ thống (vi phạm NT1 & F5 chống lạm dụng).
- Không thu thập nội dung tin nhắn/email/tài liệu, URL đầy đủ, tiêu đề cửa sổ, keylogger, screenshot.
- Không dùng tên miền người lớn thật trong test hoặc demo (chỉ dùng bộ 60 tên miền mô phỏng an toàn từ `server/seed/test_domains.csv`).

---

## 1. Tray UI cho Trẻ (`agent/src/tray_ui.py`)

> **Phụ thuộc Thành viên 1:** Chốt giao thức IPC (`\\.\pipe\OGKAgentPipe` hoặc `http://127.0.0.1:<port>` + local token) và format JSON trao đổi giữa `service.py` (`LocalSystem`) và `tray_ui.py` (User Session). Trong lúc chờ TV1, xây dựng mock IPC client để phát triển và test độc lập.

- [x] **Icon khay hệ thống & Minh bạch khi khởi động (NT1):**
  - Chạy ở quyền User thường (không cần `Administrators`), dùng `pystray` + `Pillow`.
  - Luôn hiển thị biểu tượng ở khay hệ thống khi Agent hoạt động (không có tùy chọn ẩn icon).
  - Hiện thông báo khởi động rõ ràng cho trẻ biết ứng dụng đang hoạt động.
- [x] **Kết nối IPC & Heartbeat chống lạm dụng (F5):** *(Đã có `LocalHttpIPCClient` + `MockIPCClient`; cần nối URL/token thật khi TV1 xong `service.py`)*
  - Kết nối IPC cục bộ với Agent Service để nhận trạng thái thời gian còn lại, trạng thái khóa, cảnh báo và lý do chặn.
  - Gửi heartbeat định kỳ từ `tray_ui.py` sang Service xác nhận biểu tượng khay hệ thống đang hiển thị (nếu Tray UI tắt/không hiện được icon, Service phải tự dừng theo F5).
- [x] **Cảnh báo hạn mức thời gian & Ân hạn:**
  - Hiển thị thông báo/popup khi còn **10 phút**, **5 phút**, **1 phút**.
  - Hiển thị thông báo khoảng **ân hạn 60 giây** khi hết giờ để trẻ kịp lưu bài trước khi khóa.
- [x] **Cửa sổ giải thích lý do chặn (NT4):**
  - Khi bị chặn ứng dụng hoặc trang web, hiển thị hộp thoại giải thích rõ: *cái gì bị chặn*, *lý do / nhóm luật nào (`policy_id`)*, *ai đặt luật (phụ huynh)*.
  - Tuyệt đối không chặn im lặng hoặc giả lỗi mạng.
- [x] **Kênh phản hồi của trẻ (NT3):**
  - Nút **"Xin thêm giờ"** (gửi yêu cầu `unlock_request` kèm lý do ngắn lên Server qua IPC/API).
  - Nút **"Em nghĩ trang này bị chặn nhầm"** (gửi yêu cầu xem xét domain bị chặn lên Server).
  - Hiển thị phản hồi từ phụ huynh (duyệt/từ chối, cộng thêm phút) ngay khi nhận được.
- [x] **Màn hình Minh bạch cho Trẻ (NT1 & NT5):**
  - Màn hình **"Ứng dụng này ghi nhận gì về em?"**: hiển thị đúng nội dung ngôn ngữ thân thiện cho học sinh cấp 1 từ `docs/PRIVACY.md` (Phần B).
  - Màn hình **"Hôm nay em đã dùng gì?"**: hiển thị thời gian sử dụng hôm nay, danh sách app/domain cấp 2 đã dùng (cùng bộ dữ liệu với phụ huynh) và nhật ký thay đổi luật (Audit Log) của phụ huynh.
- [x] **(NÊN CÓ) Luồng gỡ cài đặt hợp pháp:**
  - Giao diện nhập mật khẩu phụ huynh trên máy trẻ để xác thực gỡ cài đặt hợp lệ và ghi nhận sự kiện gỡ lên Server.

---

## 2. Dashboard Phụ huynh & Màn hình Trẻ (`/dashboard`)

> **Phụ thuộc Thành viên 2:** Các endpoint FastAPI (`/auth/*`, `/enroll/*`, `/policy`, `/commands`, `/reports/*`, `/audit`), cơ chế cookie session (`HttpOnly`, `Secure`, `SameSite=Lax`) + CSRF token, và mount thư mục `dashboard/templates` & `dashboard/static` trong `server/app/main.py`. Có thể thiết kế template/static trước theo `docs/TECH_CONTRACT.md`.

- [x] **Kiến trúc giao diện & Responsive Mobile:**
  - Sử dụng **Jinja2 + HTMX** (kèm CSS gọn nhẹ) đặt trong `dashboard/templates/` và `dashboard/static/`.
  - Kiểm tra và đảm bảo bố cục hoạt động mượt trên **trình duyệt điện thoại** (responsive mobile-first).
- [x] **Xác thực & Phân quyền giao diện:**
  - Trang đăng nhập / đăng xuất có gửi kèm **CSRF token** cho mọi thao tác ghi (`POST`/`PUT`/`DELETE`).
  - Phân tách rõ giao diện và quyền hiển thị giữa vai trò `parent` (toàn quyền cấu hình) và `child-view` (chỉ xem dữ liệu của chính trẻ & Audit Log, không sửa chính sách).
- [x] **Quản lý Gia đình & Ghép đôi Thiết bị:**
  - Hỗ trợ mô hình `1 phụ huynh : n trẻ : m thiết bị` (tạo/chọn hồ sơ trẻ, xem danh sách thiết bị đang online/offline).
  - Nút tạo **mã ghép đôi 8 ký tự** (hiển thị đếm ngược hạn **10 phút**) từ `POST /enroll/code`.
  - Chức năng **thu hồi (gỡ) thiết bị**.
- [x] **Trang Cấu hình Chính sách (`policy`):**
  - Hạn mức thời gian ngày thường (`daily_quota_weekday_min`) & cuối tuần (`daily_quota_weekend_min`).
  - **Ma trận lịch tuần `7×48`** (7 ngày × 48 ô 30 phút/ô) cho phép bật/tắt trực quan, dùng tốt trên cảm ứng mobile.
  - Quản lý danh sách ứng dụng chặn/cho phép (hiển thị tên + **SHA-256**).
  - Quản lý **6 nhóm tên miền** (`blocked_categories`), danh sách chặn tùy chỉnh (`custom_blocked_domains`), bật/tắt **SafeSearch**, hiển thị danh sách miễn chặn vĩnh viễn NT6 (`permanent_whitelist_domains` không cho xóa).
  - Cấu hình chế độ ngoại tuyến (`offline_grace_days`, `offline_fallback`).
- [x] **Nút Lệnh Khẩn (WebSocket `< 5s`):**
  - Các nút thao tác nhanh trên từng thiết bị: **Khóa ngay (`LOCK_NOW`)**, **Mở khóa (`UNLOCK_NOW`)**, **Cộng 15 phút (`ADD_15_MIN`)** kèm hiển thị trạng thái đã thực thi.
- [x] **Trang Duyệt Yêu cầu của Trẻ (NT3):**
  - Danh sách các yêu cầu **"Xin thêm giờ"** và **"Trang bị chặn nhầm"** chờ duyệt; nút Chấp nhận / Từ chối kèm ghi chú phản hồi gửi về Tray UI của trẻ.
- [x] **Trang Báo cáo, Audit Log & Quyền Xóa Dữ liệu:**
  - Biểu đồ thời lượng sử dụng theo **ngày / tuần**.
  - Bảng **Top 10 ứng dụng**, **Top 10 tên miền cấp 2**, tổng **số lần bị chặn**.
  - Bảng xem **Audit Log** (ai sửa, lúc nào, IP, giá trị cũ → mới).
  - Nút **"Xóa toàn bộ dữ liệu của con tôi"** (có hộp thoại xác nhận, kích hoạt xóa đồng thời trên Server và đẩy `WIPE_LOCAL_DATA` xuống Agent).
- [x] **Màn hình Minh bạch cho Trẻ (`child-view`):**
  - Giao diện thân thiện cho trẻ xem **"Hôm nay em đã dùng gì"** (cùng nguồn dữ liệu với phụ huynh) và **Nhật ký thay đổi luật của phụ huynh** (NT5).
- [x] **(NÊN CÓ) Xuất báo cáo tuần:** *(Đã hiện thực xuất CSV trong `dashboard/app_adapter.py`)*
  - Nút xuất báo cáo tuần ra định dạng **CSV** hoặc **PDF**.

---

## 3. Kiểm thử Tự động (`/tests`)

> Lưu ý: Phối hợp TV1 & TV2 khi các module core sẵn sàng để nối test vào code thật, chạy bằng `pytest tests/ -v`.

- [x] **Unit Tests (`tests/unit/`) — Tối thiểu 15 unit tests:** *(Đã hoàn thành 19/19 unit tests PASS)*
  - [ ] Logic đếm screen-time & loại trừ thời gian máy khóa / idle > 5 phút (sai số `<= ±30s/giờ`).
  - [ ] Cơ chế **monotonic clock** chống chỉnh đồng hồ hệ thống & phát hiện lệch giờ server (M6).
  - [ ] Kiểm tra cảnh báo 10 / 5 / 1 phút và khoảng ân hạn 60 giây.
  - [ ] Xác minh chữ ký **HMAC** của Policy JSON (chấp nhận policy hợp lệ, từ chối policy bị sửa đổi / hạ version).
  - [ ] Đối chiếu ứng dụng theo tên tiến trình **kèm SHA-256** (đổi tên `.exe` vẫn bị chặn).
  - [ ] Lọc DNS theo 6 nhóm phân loại & chặn toàn bộ subdomain.
  - [ ] Bảo vệ danh sách miễn chặn vĩnh viễn **NT6** (cổng trường học, `111.gov.vn`, dịch vụ khẩn cấp không thể bị chặn).
  - [ ] Cưỡng chế **SafeSearch** qua DNS & xử lý chặn DoH / canary domain.
  - [ ] Kiểm tra chuẩn lược đồ sự kiện F3 (đúng 7 trường, `subject` chỉ là tên app/domain cấp 2, không lưu URL đầy đủ).
  - [ ] Xác thực mật khẩu (Argon2id/scrypt, tối thiểu 10 ký tự), khóa tạm sau 5 lần sai.
  - [ ] Kiểm tra **RBAC** 3 vai trò (`parent`, `child-view`, `admin`) và chống **IDOR** (phụ huynh A không xem/sửa được trẻ của phụ huynh B).
  - [ ] Kiểm tra bảo vệ **CSRF** trên các thao tác ghi của Dashboard.
  - [ ] Kiểm tra mã ghép đôi 8 ký tự hết hạn sau 10 phút & không dùng lại được.
  - [ ] Kiểm tra tự động xóa sự kiện quá 90 ngày.
  - [ ] Kiểm tra logic Tray UI heartbeat (mất heartbeat/icon -> cờ dừng service theo F5).
- [x] **Integration Tests (`tests/integration/`) — Tối thiểu 5 kịch bản tích hợp:** *(Đã hoàn thành 5/5 kịch bản PASS; cần nối vào FastAPI/Service thật sau khi TV1 & TV2 merge)*
  - [ ] **Kịch bản 1 — Enrollment:** Tạo mã 8 ký tự -> Agent enroll với device fingerprint -> nhận `device_id`, `access_token` (15p), `refresh_token` -> thu hồi thiết bị.
  - [ ] **Kịch bản 2 — Heartbeat & Policy Sync (`< 60s`):** Phụ huynh đổi policy trên Server (`policy_version` tăng + ký HMAC) -> Agent heartbeat phát hiện lệch version -> tải và áp policy mới.
  - [ ] **Kịch bản 3 — WebSocket Lệnh khẩn (`< 5s`):** Dashboard gửi `LOCK_NOW` / `UNLOCK_NOW` / `ADD_15_MIN` -> Agent nhận qua `WS /commands` trong `< 5 giây`.
  - [ ] **Kịch bản 4 — Offline Cache & Idempotency Sync:** Ngắt kết nối Server -> Agent áp policy cache & đệm sự kiện -> nối lại mạng -> gửi lô sự kiện có `idempotency_key` (gửi lặp không sinh bản ghi trùng).
  - [ ] **Kịch bản 5 — Xóa Dữ liệu Toàn phần:** Phụ huynh bấm *"Xóa toàn bộ dữ liệu của con tôi"* -> xóa sạch trên Server DB + đẩy `WIPE_LOCAL_DATA` xóa cache cục bộ trên Agent.
- [ ] **Ảnh chụp kết quả (`tests/screenshots/`):**
  - [ ] Chạy toàn bộ `pytest tests/ -v` và lưu ảnh chụp kết quả xanh (pass 100%) vào `tests/screenshots/`.

---

## 4. Kiểm thử Máy sạch, README & Video Demo

- [ ] **Cập nhật [README.md](../README.md):**
  - Điền tài khoản demo (`parent`, `child-view`, `admin`) sau khi TV2 chốt `seed_data.py`.
  - Hoàn thiện từng bước lệnh cài đặt Server, Agent Service (phối hợp `agent/README_SERVICE.md`), Tray UI và chạy `pytest`.
- [ ] **Kiểm thử cài đặt trên máy ảo Windows 10/11 sạch:**
  - Làm theo đúng `README.md` và `agent/README_SERVICE.md` từ đầu.
  - Đo thời gian thực tế đảm bảo **`<= 15 phút`**.
  - Kiểm tra vận hành bằng tài khoản trẻ **không thuộc nhóm `Administrators`** (xác nhận trẻ không thể sửa `C:\ProgramData\OGK-Agent` hay tắt service trái phép).
- [ ] **Quay & dựng `/demo/video.mp4`:**
  - Thời lượng **5–7 phút**, có phụ đề hoặc thuyết minh tiếng Việt rõ ràng.
  - Bắt buộc thể hiện đủ các phân cảnh:
    1. Tray UI hiển thị minh bạch khi khởi động (NT1) + màn hình *"Ứng dụng này ghi nhận gì về em"*.
    2. Cảnh báo screen-time **10 / 5 / 1 phút** & khoảng ân hạn 60 giây.
    3. Chặn ứng dụng theo **SHA-256** (kể cả khi đổi tên file `.exe`) + hộp thoại giải thích lý do chặn (NT4).
    4. Chặn tên miền mô phỏng + cưỡng chế **SafeSearch** + whitelist NT6 vẫn truy cập được.
    5. Trẻ bấm nút **"Xin thêm giờ"** / **"Chặn nhầm"** (NT3) -> Phụ huynh duyệt trên **Dashboard mobile** -> phản hồi về máy trẻ.
    6. Màn hình **"Hôm nay em đã dùng gì"** & Audit Log (NT5) + lệnh khẩn (`< 5s`) + nút **"Xóa toàn bộ dữ liệu của con tôi"**.

---

## 5. Tài liệu Báo cáo & Việc Chung Cả Nhóm

- [x] **Viết báo cáo LaTeX (`docs/latex/main_report/`):** *(Đã hoàn thiện `chapter5.tex` & bảng kết quả test trong `chapter6.tex`)*
  - Hoàn thiện `chapter5.tex` (*Giao diện Minh bạch & Dashboard Phụ huynh*: thiết kế UX/UI cho trẻ cấp 1, Tray UI, Dashboard responsive, NT1/NT3/NT4/NT5).
  - Hoàn thiện phần Kiểm thử & Đánh giá trong `chapter6.tex` (kết quả unit/integration test, kiểm thử máy sạch `<= 15 phút`, ảnh minh họa).
- [x] **Cập nhật [docs/AI_USAGE.md](../docs/AI_USAGE.md):** Ghi nhận trung thực mọi lần dùng AI của Thành viên 3 và cách kiểm chứng.
- [ ] **Điền tên & `% đóng góp` trong [docs/TODO.md](../docs/TODO.md)** và trang bìa `docs/latex/main_report/main.tex`.
- [ ] **Kiểm tra chéo gói nộp bài & Tập vấn đáp chéo cả 3 người:**
  - Nắm vững không chỉ phần UI/Dashboard/QA mà cả kiến trúc tổng thể, luồng gói tin DNS M1, bảng so sánh M2, các bypass M3, bảo mật F5 và khung pháp lý Việt Nam (NĐ 13/2023, Luật Trẻ em, Luật ANM).

---

## 6. Thứ tự Thực hiện Đề xuất (Để không bị chặn bởi TV1 & TV2)

1. **Tuần 1–2 (Làm độc lập ngay):**
   - Thống nhất hợp đồng IPC với TV1 & hợp đồng API/template với TV2.
   - Dựng khung giao diện `dashboard/templates/` + `dashboard/static/` (responsive mobile, ma trận lịch `7×48`, các trang phụ huynh & `child-view`).
   - Dựng `agent/src/tray_ui.py` với mock IPC client (icon `pystray`, popup cảnh báo 10/5/1p, cửa sổ giải thích chặn NT4, nút xin thêm giờ/chặn nhầm, 2 màn hình NT1/NT5).
2. **Tuần 3–4 (Tích hợp):**
   - Nối `tray_ui.py` vào IPC thật của TV1 (`service.py`).
   - Nối `dashboard/` vào các router FastAPI thật của TV2 (`main.py`, `auth`, `enroll`, `policy`, `commands`, `reports`, `audit`).
   - Viết dần `tests/unit/` (>= 15 tests) song song khi các module Agent & Server hoàn thiện.
3. **Tuần 5 (Kiểm thử toàn diện):**
   - Viết và chạy `tests/integration/` (>= 5 kịch bản), chụp ảnh lưu vào `tests/screenshots/`.
   - Test cài đặt trên máy ảo Windows 10/11 sạch (`<= 15 phút`) với user không phải Admin; chốt `README.md`.
4. **Tuần 6 (Đóng gói & Demo):**
   - Quay/dựng `demo/video.mp4` (5–7 phút).
   - Hoàn thiện `chapter5.tex`, `chapter6.tex`, `docs/AI_USAGE.md`, kiểm tra chéo gói nộp bài và tập vấn đáp.
