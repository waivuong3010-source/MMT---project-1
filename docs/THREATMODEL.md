# Mô hình Mối đe dọa & Kiểm thử Bảo mật (THREATMODEL.md)

> Phạm vi: OGK-Agent (Windows), OGK-Server (FastAPI) và Dashboard. Phương pháp: STRIDE theo luồng dữ liệu
> Agent ↔ Server ↔ Dashboard, đối chiếu checklist OWASP ASVS 4.0 (mức L1, một phần L2).
> Cột **Kiểm chứng** trỏ tới test tự động trong `tests/` để giảng viên chạy lại.

## 1. Phạm vi sử dụng hợp pháp & Nguyên tắc chống lạm dụng
- Sản phẩm **chỉ** dùng trong gia đình: cha/mẹ (người giám hộ hợp pháp) quản lý máy tính của con **dưới 16 tuổi**,
  với sự đồng ý được ghi nhận tại bước ghép đôi (enrollment): ai tạo mã, lúc nào, từ IP nào (`audit_logs`, `devices.consent_*`).
- **Không** dùng để theo dõi người trưởng thành (vợ/chồng, nhân viên, người thuê nhà…). Việc đó có thể vi phạm
  Luật Bảo vệ dữ liệu cá nhân số 91/2025/QH15 (hiệu lực từ 01/01/2026, thay thế Nghị định 13/2023/NĐ-CP), Nghị định 356/2025/NĐ-CP và Điều 159 Bộ luật Hình sự (xâm phạm bí mật thư tín…).
- Theo Điều 24 Luật 91/2025/QH15, cha mẹ/người giám hộ đại diện thực hiện quyền cho trẻ và trẻ từ đủ 7 tuổi được thông báo minh bạch khi Tray UI khởi động, đồng thời có thể mở màn hình *"Ứng dụng này ghi nhận gì về em?"* bất cứ lúc nào từ menu khay hệ thống hoặc Child App (bước lưu dấu xác nhận đồng ý riêng của trẻ chưa được hiện thực trong phạm vi đồ án và được ghi nhận là hướng phát triển).
- **Chống stalkerware:** không có chế độ ẩn; nếu Tray UI không hiển thị được biểu tượng, Agent tự dừng;
  không thu thập nội dung, phím gõ, ảnh màn hình, URL đầy đủ hay tiêu đề cửa sổ (máy chủ **từ chối** trường ngoài lược đồ F3).

## 2. Tài sản cần bảo vệ & Ranh giới tin cậy
| Tài sản | Nơi lưu | Biện pháp chính |
| :--- | :--- | :--- |
| Mật khẩu phụ huynh | `users.password_hash` | Argon2id (t=3, m=64 MiB, p=2), ≥ 10 ký tự |
| Phiên dashboard | Cookie `ogk_session` + `web_sessions` | Chỉ lưu SHA-256 token; HttpOnly, Secure, SameSite=Lax, 12 giờ, thu hồi phía server |
| Token thiết bị | `device_tokens` | Chỉ lưu SHA-256; access 15 phút, refresh 30 ngày xoay vòng, thu hồi khi gỡ |
| Chính sách | `policies` + cache Agent | HMAC-SHA256, `policy_version` tăng dần, Agent chặn hạ cấp |
| Dữ liệu trẻ nhập tự do (tên, lý do) | `*_enc` | AES-256-GCM, khóa `OGK_AES_KEY` từ env, AAD theo trường |
| Fingerprint thiết bị, mã ghép | `devices.fingerprint_hash`, `enroll_codes.code_hash` | HMAC-SHA256 với pepper `OGK_DEVICE_PEPPER` |

Ranh giới tin cậy: (1) Internet/LAN giữa Agent và Server; (2) trình duyệt phụ huynh ↔ Server; (3) tài khoản Windows của trẻ ↔ Service `SYSTEM`.

## 3. Phân tích STRIDE (10 mối đe dọa)

> Bao gồm kịch bản **"chính trẻ là người tấn công"** (#2, #3, #7, #10) và **"sản phẩm bị lạm dụng để theo dõi người lớn (stalkerware)"** (#6).

| # | STRIDE | Mối đe dọa / Kịch bản | Đối tượng | Mức | Biện pháp đã hiện thực | Kiểm chứng / Giới hạn còn lại |
| :-: | :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | **S**poofing | MITM giả mạo OGK-Server để đẩy chính sách giả hoặc đánh cắp token | Agent ↔ Server | Cao | TLS 1.2+ (`run_server.py`, TLS 1.1 bị từ chối); Agent ghim chứng chỉ SHA-256 **ngay trong bước bắt tay TLS** trước khi gửi bất kỳ byte HTTP/Bearer token nào (`_PinnedSSLContext`); khóa HMAC được cấp phát qua kênh TLS đã ghim khi `--enroll` bằng mã 1 lần và không dùng giá trị mặc định yếu | Đã thử: TLS 1.1 bị từ chối, TLS 1.3 thành công, `test_pre_request_tls_pin_rejects_before_sending_http_bytes` (0 request lọt sang server giả). Giới hạn: khóa HMAC đối xứng nằm trên máy trẻ (xem #2) |
| 2 | **T**ampering | **Trẻ tấn công:** sửa cache chính sách trong `ProgramData` để tăng quota | Agent cục bộ | Cao | ACL `ProgramData\OGK-Agent` chỉ SYSTEM/Administrators ghi; chính sách ký HMAC-SHA256, Agent từ chối bản bị sửa và bản có `policy_version` thấp hơn | `test_server_policy_hmac_is_accepted_by_agent_and_rejects_tampering`. Giới hạn: trẻ có quyền Admin đọc được khóa HMAC → hướng nâng cấp: chữ ký Ed25519 (khóa riêng chỉ ở server) |
| 3 | **T**ampering | **Trẻ tấn công:** lùi đồng hồ hệ thống, đổi tên `.exe`, đổi DNS/bật DoH | Agent | Trung bình | Đồng hồ đơn điệu + server trả `server_utc_ts`, tính `clock_skew_sec` mỗi heartbeat và cảnh báo khi lệch > 120 s; chặn app theo SHA-256 (server bắt buộc kèm SHA-256); danh sách DoH (`doh_bypass`) đẩy xuống Agent; `NetworkDnsGuard` khóa DNS card mạng về `127.0.0.1` và chặn outbound `53`/`853` qua WFP khi chạy Service `LocalSystem` | `test_e2e_1_*`, `test_default_policy_blocks_test_set_with_zero_false_positive`, `test_network_guard.py`. Giới hạn: VPN/DoH hardcode IP (`1.1.1.1:443`) và chế độ `--console` non-Admin (phân tích M3) |
| 4 | **R**epudiation | Phụ huynh chối đã đổi luật/khóa máy; gỡ cài đặt trái phép | Server | Trung bình | `audit_logs` ghi **ai, lúc nào, IP nào, giá trị cũ → mới** cho mọi thao tác ghi (policy, tạm nghỉ 2 giờ, nhiệm vụ thưởng giờ, lệnh khẩn, duyệt yêu cầu, thu hồi, xóa dữ liệu, đăng nhập/khóa tài khoản, bật/tắt 2FA); nối chuỗi băm SHA-256 (`prev_hash` → `entry_hash`) có điểm neo ký HMAC (`audit_pruned_anchor`) khi dọn bản ghi > 365 ngày kèm API `GET /audit/verify` phát hiện sửa/xóa dòng hoặc xóa hash; trẻ xem được (NT5); gỡ hợp pháp cần mật khẩu phụ huynh (+ mã TOTP nếu bật 2FA, áp dụng khóa 15 phút sau 5 lần sai) và ghi `uninstall_authorized/denied` | `test_f5_audit_log_hash_chain_detects_tampering`, `test_audit_chain_detects_null_hash_and_validates_pruned_anchor`, `test_device_uninstall_enforces_totp_and_lockout`. Giới hạn: kẻ chiếm toàn quyền DB và khóa server có thể tính lại cả chuỗi nếu không đẩy hash gốc ra kho ngoài (WORM) |
| 5 | **I**nfo Disclosure | **IDOR:** phụ huynh gia đình khác hoặc tài khoản trẻ đọc dữ liệu trẻ khác bằng cách đổi `child_id` | Server API | Cao | Kiểm tra sở hữu **trong câu truy vấn** (`owned_children_stmt`, `get_owned_child`, `get_owned_device`), trả 404 để không lộ sự tồn tại; RBAC 3 vai trò; `child_id`/`device_id` của sự kiện lấy từ token, không tin client | `test_idor_other_parent_and_child_view_cannot_cross_access` |
| 6 | **I**nfo Disclosure | **Stalkerware:** cài lén để theo dõi vợ/chồng/nhân viên | Toàn hệ thống | Nghiêm trọng | Không chế độ ẩn; Tray UI bắt buộc + Agent tự dừng nếu mất icon; thông báo khi khởi động; tối thiểu dữ liệu (schema F3 `extra="forbid"`, URL rút về tên miền cấp 2, đường dẫn app rút về tên tệp); không có tính năng đọc tin nhắn/keylog/screenshot; tài liệu nêu rõ phạm vi hợp pháp | `test_event_schema_rejects_extra_fields_and_minimizes_subject`. Giới hạn: không ngăn được người cố tình nói dối khi tự nhận là phụ huynh |
| 7 | **D**oS | **Trẻ tấn công:** brute-force mật khẩu phụ huynh, spam "Xin thêm giờ", dò mã ghép đôi | Server Auth/API | Trung bình | Khóa tạm 15 phút sau 5 lần sai; rate limit theo IP (login 20/phút, enroll 10/phút, chung 600/phút); yêu cầu của trẻ 6/phút/thiết bị; mã ghép 32⁸ ≈ 1,1·10¹² tổ hợp, dùng 1 lần, hạn 10 phút | `test_login_lockout_15_minutes_after_5_failures`, `test_login_rate_limit_per_ip`, `test_enroll_code_single_use_and_expires_after_10_minutes`. Giới hạn: rate limit trong bộ nhớ (1 tiến trình) |
| 8 | **E**oP | Khai thác IPC cục bộ (Tray UI / Child App user ↔ Service SYSTEM) để chạy lệnh trái phép hoặc trỏ Agent sang server giả | Windows IPC | Cao | Chỉ lắng nghe `127.0.0.1` + token cục bộ so sánh hằng thời gian (`OGK-Agent-IPC\ipc_token.txt`); tập lệnh hẹp; `/ipc/enroll` bắt buộc URL HTTPS, từ chối đổi `server_url` khi thiết bị đã ghép đôi nếu không xác thực đúng mật khẩu phụ huynh (+ mã TOTP 2FA) trên máy chủ hiện tại, và dừng/khởi động lại luồng WebSocket + khóa đồng bộ khi chuyển máy chủ | `test_service_ipc.py`, `test_ipc_enroll_zero_terminal_reenroll_antihijack_and_peek`, `test_ipc_enroll_restarts_ws_thread_on_server_switch_and_null_fg_app` |
| 9 | **S**poofing / **T** | **CSRF / chiếm phiên dashboard:** trang độc dụ phụ huynh bấm "mở khóa" hoặc đánh cắp cookie | Dashboard | Cao | Synchronizer token gắn với phiên server cho mọi thao tác ghi; double-submit cookie cho form đăng nhập; cookie HttpOnly+Secure+SameSite=Lax; CSP `default-src 'self'`, `frame-ancestors 'none'`, `X-Frame-Options: DENY`; đăng xuất hủy phiên phía server | `test_login_requires_csrf_and_logout_revokes_session_server_side`, `test_session_cookie_flags`, `test_e2e_7_dashboard_html_login_and_pages` |
| 10 | **I**nfo Disclosure / **E** | **Trẻ tấn công:** dùng token thiết bị lấy được trên máy để giả mạo thiết bị khác, gửi sự kiện giả hoặc tự duyệt yêu cầu | Server API | Trung bình | Token gắn cứng với `device_id`; heartbeat sai `device_id` → 403; token thiết bị không có quyền gọi API phụ huynh (duyệt yêu cầu, đổi policy cần phiên + CSRF); thu hồi thiết bị → 401 ngay | `test_e2e_1_enroll_heartbeat_hmac_policy_and_revoke`, `test_e2e_6_*`. Giới hạn: trẻ có token vẫn gửi được sự kiện giả *của chính mình* |

## 4. Checklist OWASP ASVS (OGK-Server & Dashboard)
- [x] **V2.1 Mật khẩu:** tối thiểu 10 ký tự (`validate_password_policy`). 
- [x] **V2.4 Lưu mật khẩu:** Argon2id qua `argon2-cffi` (tham số OWASP). 
- [x] **V2.2 Chống tấn công tự động:** khóa 15 phút sau 5 lần sai + rate limit theo IP; so sánh băm giả khi sai tên đăng nhập (chống dò tài khoản theo thời gian). 
- [x] **V3.2/3.4 Cookie phiên:** `HttpOnly`, `Secure`, `SameSite=Lax`, `Max-Age=43200` (12 giờ). 
- [x] **V3.3 Hủy phiên:** đăng xuất đặt `revoked_at` phía server; cookie cũ dùng lại → 401. 
- [x] **V4.1/4.2 Kiểm soát truy cập:** RBAC `parent`/`child-view`/`admin`; kiểm tra sở hữu tại tầng truy vấn, trả 404 (chống IDOR). 
- [x] **V4.2.2 CSRF:** token gắn phiên cho mọi POST/PUT; form đăng nhập dùng double-submit cookie. 
- [x] **V5.1 Kiểm tra đầu vào:** Pydantic + kiểm tra nghiệp vụ (ma trận 7×48, SHA-256 64 hex, tên miền hợp lệ, enum sự kiện, chặn trường lạ). 
- [x] **V6.2 Mật mã lưu trữ:** AES-256-GCM (nonce 96-bit ngẫu nhiên, AAD theo trường); khóa từ env, không hardcode; `OGK_ENV=production` từ chối khởi động khi thiếu khóa. 
- [x] **V7.1 Nhật ký:** audit log không chứa mật khẩu/token; trẻ xem log không thấy IP phụ huynh. 
- [x] **V8.3 Dữ liệu nhạy cảm:** tối thiểu hóa (F3), tự xóa sau 90 ngày, nút "Xóa toàn bộ dữ liệu của con tôi". 
- [x] **V9.1 Truyền tải:** TLS 1.2+ (đã kiểm: TLS 1.1 bị từ chối), HSTS; Agent ghim chứng chỉ. 
- [x] **V13.2 API:** token thiết bị Bearer ngắn hạn, refresh xoay vòng, danh sách thu hồi. 
- [x] **V14.4 HTTP headers:** CSP, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Cache-Control: no-store`. 
- [x] **V2.8 MFA (TOTP):** RFC 6238 thuần stdlib (6 chữ số, bước 30s, ±1 chu kỳ), bí mật mã hóa AES-256-GCM trong `users.totp_secret_enc` (cấu hình mới staging riêng ở `totp_pending_secret_enc`, trả 409 nếu 2FA đang bật), cưỡng chế mã dùng 1 lần **nguyên tử ở tầng SQL** (`consume_totp` cập nhật có điều kiện `totp_last_step`, đồng thời tiêu thụ bước mã khi bật 2FA theo RFC 6238 §5.2, migration `0004_totp_replay_guard.sql`) chống phát lại mã và race TOCTOU trên đăng nhập, tắt 2FA và gỡ cài đặt Agent kèm cơ chế khóa 15 phút + audit `account_locked`; kích hoạt/tắt qua `/auth/totp/*` và `/dashboard/security`. (`test_f5_totp_setup_enable_login_and_disable`, `test_totp_setup_409_when_enabled_and_login_rejects_replay`, `test_totp_single_use_blocks_cross_endpoint_replay_on_disable_and_uninstall`, `test_totp_enable_consumes_step_and_lockout_audits_on_disable_and_uninstall`)
- [x] **V7.3 Bảo vệ log toàn vẹn:** hash chain SHA-256 (`prev_hash`, `entry_hash`) trên `audit_logs` kèm điểm neo ký HMAC (`audit_pruned_anchor`) khi dọn log quá 365 ngày, kiểm chứng qua `GET /audit/verify` và hiển thị badge trên `/dashboard/reports`. (`test_f5_audit_log_hash_chain_detects_tampering`, `test_audit_chain_detects_null_hash_and_validates_pruned_anchor`)

## 5. Rủi ro chấp nhận (có nêu rõ giới hạn)
1. Trẻ có quyền Administrators cục bộ, khởi động từ USB hoặc vào Safe Mode có thể vô hiệu hóa Agent → yêu cầu tài khoản trẻ **không** thuộc Administrators (README_SERVICE.md), phân tích chi tiết ở M3.
2. Khóa HMAC đối xứng phải có trên Agent để xác minh → kẻ có quyền Admin đọc được. Hướng nâng cấp: Ed25519.
3. Rate limit & hub WebSocket nằm trong bộ nhớ một tiến trình — đủ cho lab, cần Redis nếu chạy nhiều worker.
4. **Triển khai công khai qua Cloudflare Tunnel (`server/scripts/deploy_cloudflare.ps1`):** Khi mở công khai `OGK-Server` phục vụ demo nhiều máy/VM/điện thoại qua Quick Tunnel (`*.trycloudflare.com`) hoặc Zero Trust Named Tunnel (`-TunnelToken`), kết nối TLS từ Agent/trình duyệt kết thúc tại Cloudflare Edge rồi chuyển tiếp qua đường hầm mã hóa về `OGK-Server` cục bộ; Agent sử dụng kho CA công khai của hệ điều hành thay vì `ca.crt` tự ký trong lab. Trong môi trường sản xuất cần kiểm soát đầu-cuối tuyệt đối, khuyến nghị triển khai trực tiếp trên máy chủ riêng có chứng chỉ TLS do tổ chức sở hữu.
