# Hợp đồng Kỹ thuật Nội bộ Nhóm (API, Schema & Giao thức)

> Tài liệu giúp 3 thành viên làm việc song song không bị lệch giao tiếp giữa **Agent**, **Server** và **Dashboard**.

## 1. Lược đồ Sự kiện (F3 / NT2 — Bắt buộc cố định)
```json
{
  "idempotency_key": "uuid-v4",
  "ts": "2026-11-25T09:30:00Z",
  "device_id": "dev_01",
  "child_id": "child_01",
  "type": "blocked_domain",
  "subject": "example-game.com",
  "duration_sec": 0,
  "policy_id": "pol_v3"
}
```
- `type` chỉ thuộc tập:
  `app_start`, `app_stop`, `domain_query`, `blocked_app`, `blocked_domain`, `quota_warning`, `locked`, `unlock_request`, `override_granted`.
- `subject`: **chỉ là** tên ứng dụng hoặc tên miền cấp hai (không lưu URL đầy đủ).

## 2. Cấu trúc Policy JSON (có HMAC/Chữ ký)
```json
{
  "policy_id": "pol_01",
  "policy_version": 1,
  "child_id": "child_01",
  "age_group": "6-11",
  "daily_quota_weekday_min": 90,
  "daily_quota_weekend_min": 120,
  "schedule_matrix_7x48": [[1, 1, 0]],
  "blocked_apps": [{"name": "game.exe", "sha256": "..."}],
  "allowed_apps": [],
  "app_group_budgets": [
    {"group_id": "study", "label": "Học tập", "daily_limit_min": null, "exempt_from_daily_quota": true, "apps": [{"name": "scratch.exe", "sha256": ""}]},
    {"group_id": "games", "label": "Trò chơi", "daily_limit_min": 45, "exempt_from_daily_quota": false, "apps": [{"name": "roblox.exe", "sha256": "..."}]}
  ],
  "blocked_categories": ["social", "adult_sim"],
  "custom_blocked_domains": [],
  "permanent_whitelist_domains": ["111.gov.vn"],
  "safesearch_enforced": true,
  "lock_manual_dns": true,
  "offline_grace_days": 3,
  "offline_fallback": "fail-open",
  "signature_hmac": "<hex-hmac-sha256>"
}
```

## 3. Các Endpoint Chính trên OGK-Server
- `POST /auth/login`, `POST /auth/logout`
- `POST /enroll/code` (phụ huynh tạo mã 8 ký tự, hạn 10 phút)
- `POST /enroll` (agent gửi mã + device_fingerprint -> trả `device_id`, `access_token` 15p, `refresh_token`)
- `POST /heartbeat` (60s/lần: gửi trạng thái, quota đã dùng, `policy_version`, `agent_utc_ts` -> trả `latest_policy_version`, `server_utc_ts`, `pending_commands`)
- `GET /policy` (agent lấy policy mới nhất kèm HMAC khi lệch version)
- `POST /events` (agent gửi lô sự kiện khi online hoặc sync sau offline)
- `WS /commands` (WebSocket đẩy lệnh khẩn `< 5s`: `LOCK_NOW`, `UNLOCK_NOW`, `ADD_15_MIN`, `WIPE_LOCAL_DATA`)
- `GET /reports/summary`, `GET /audit`

## 4. Giao tiếp Cục bộ trên máy trẻ (Service <-> Tray UI)
- Giao thức: `Named Pipe` (`\\.\pipe\OGKAgentPipe`) hoặc `http://127.0.0.1:<port>` kèm local token.
- Chức năng tối thiểu: lấy thời gian còn lại, nhận thông báo cảnh báo 10/5/1p, nhận sự kiện giải thích lý do chặn (NT4), gửi yêu cầu *"Xin thêm giờ"* / *"Trang bị chặn nhầm"* (NT3), kiểm tra heartbeat của Tray UI (nếu Tray UI không chạy/không hiện icon -> Service tự dừng theo yêu cầu chống lạm dụng).

## 5. Bổ sung từ OGK-Server (Thành viên 2 — đã hiện thực trong `/server`)

### 5.1. Trường mới trong Policy JSON (đều nằm trong phạm vi chữ ký HMAC)
| Trường | Ý nghĩa | Việc Agent cần làm |
| :--- | :--- | :--- |
| `category_blocked_domains` | Danh sách tên miền thuộc các nhóm trong `blocked_categories`, server tính sẵn từ bảng phân loại 234 mục (đã loại NT6 và `allowed_domains`) | `dns_engine.set_category_domains(set(policy["category_blocked_domains"]))` sau mỗi lần `apply_policy` thành công |
| `allowed_domains` | Ngoại lệ phụ huynh duyệt (ví dụ sau yêu cầu "chặn nhầm") | Đã được loại khỏi 2 danh sách chặn ở server, Agent không cần xử lý thêm |
| `app_group_budgets` | Danh sách ngân sách độc lập theo nhóm ứng dụng (`study` không giới hạn, `games` 45p...) | `ScreenTimeTracker` giữ bộ đếm riêng từng `group_id` và `AppController` chặn nhóm đã hết ngân sách |
| `lock_manual_dns` | Cờ bật khóa DNS card mạng về `127.0.0.1` + WFP chặn outbound cổng `53`/`853` (F2 NÊN CÓ) | `NetworkDnsGuard` khóa/giám sát card mạng và áp bộ lọc WFP động khi chạy Service `LocalSystem` |
| `blocked_url_paths` | Danh sách quy tắc `tenmien.com/duong-dan` cho HTTP/HTTPS proxy cục bộ (F2 CÓ THÌ TỐT; đã loại NT6) | `HttpPathProxyEngine` / `LocalHttpProxyServer` (`127.0.0.1:8888`, bật qua `OGK_ENABLE_HTTP_PROXY=1`; TLS inspection chọn lọc bật qua `OGK_ENABLE_HTTPS_INSPECTION=1`); log sự kiện **chỉ** lưu SLD |
| `eye_break_enabled` | Cờ bật gợi ý nghỉ mắt 20-20-20 mỗi 20 phút sử dụng liên tục (F3 CÓ THÌ TỐT) | `ScreenTimeTracker.pop_eye_break_reminder()` → đẩy thông báo `eye_break` sang Tray UI |
| `parent_pause_until` | Mốc UTC ISO khi đang bật chế độ tạm nghỉ phụ huynh 2 giờ (F4 CÓ THÌ TỐT; do server quản lý) | Tạm dừng đếm giờ, khóa lịch/quota, chặn app, lọc DNS/proxy và nhắc nghỉ mắt cho đến mốc này (đối chiếu `effective_utc_dt()`); lệnh `LOCK_NOW` xóa tạm nghỉ |
| `daily_reward_bonus` | `{"day": "YYYY-MM-DD", "minutes": N}` — tổng phút thưởng nhiệm vụ đã duyệt trong ngày (F1 CÓ THÌ TỐT; do server quản lý) | `ScreenTimeTracker` cộng chính xác `N * 60` giây vào hạn mức ngày hiện tại (không làm tròn 15p) |
| `issued_at` | Thời điểm server ký (UTC ISO) | Tùy chọn: hiển thị/ghi log |

- `blocked_categories` nhận: `education`, `entertainment`, `social`, `games`, `adult_sim` (không phù hợp lứa tuổi — chỉ tên miền mô phỏng), `uncategorized` và nhãn phụ `gambling_sim`, `doh_bypass`. Không cho phép chặn `education`.
- Canonical HMAC: `json.dumps(policy_bỏ_signature, sort_keys=True, separators=(",", ":"), ensure_ascii=False)` — **trùng** `agent/src/policy_enforcer.canonical_policy_bytes`. Khóa được cấp phát tự động cho Agent trong phản hồi `POST /enroll` qua kênh TLS được ghim chứng chỉ (vẫn có thể ghi đè qua biến môi trường `OGK_HMAC_SECRET`; Agent **không** dùng khóa mặc định yếu).

### 5.2. Phản hồi các endpoint đồng bộ
- `POST /enroll` → `{device_id, child_id, child_name, policy_id, latest_policy_version, access_token, refresh_token, hmac_secret, token_type, expires_in}`. Khi ghép đôi lại sang hồ sơ trẻ khác, Agent tự động xóa sạch cache chính sách/sự kiện/thời lượng của trẻ cũ trước khi lưu trạng thái mới.
- `POST /enroll/refresh` `{refresh_token}` → cặp token mới (xoay vòng nguyên tử chống race condition). Access token hết hạn sau 15 phút → server trả 401, Agent gọi refresh.
- `POST /heartbeat` → nhận thêm trường tùy chọn `app_group_usage: {group_id: used_seconds}` và trả `{latest_policy_version, policy_id, server_utc_ts (epoch giây, float), clock_skew_sec, clock_skew_warning, next_heartbeat_sec, pending_commands:[{command_id, action, issued_at}]}`.
- `POST /events` → `{ok, accepted, duplicates, rejected}`; tối đa 500 sự kiện/lô; dùng `INSERT ... ON CONFLICT DO NOTHING` từng dòng (không rollback cả lô khi trùng khóa); sự kiện có `ts` hỏng, cũ hơn 90 ngày hoặc ở tương lai > 1 ngày bị bỏ qua từng cái (`rejected`); trường ngoài lược đồ F3 → 422. `device_id`/`child_id` lấy từ token.
- `WS /commands` (header `Authorization: Bearer <access>`) → mỗi tin nhắn `{command_id, action, issued_at}`; lệnh tồn được gửi ngay khi kết nối; chấp nhận rồi đóng mã `4401` khi token sai/hết hạn/thiết bị bị thu hồi để Agent nhận đúng mã `4401` và refresh token. Khi nhận `WIPE_LOCAL_DATA`, Agent xóa sạch dữ liệu hoạt động & cache chính sách của trẻ nhưng **giữ nguyên trạng thái ghép đôi** (token, `hmac_secret`, `pinned_server_sha256`, `dns_backup_v1`).

### 5.3. Endpoint mới cho Agent / Tray UI (NT3, F4)
- `POST /device/requests` `{kind: "extra_time"|"false_positive", requested_minutes?, subject?, reason}` — Service chuyển tiếp yêu cầu từ IPC `/ipc/requests/*` lên server.
- `GET /device/requests` — Agent lấy phản hồi của phụ huynh (`status`, `parent_note`) để hiển thị trên Tray UI.
- `POST /device/uninstall` `{parent_password, reason, totp_code?}` — xác minh mật khẩu phụ huynh (+ mã TOTP nếu tài khoản đã bật 2FA, áp dụng khóa tạm 15 phút sau 5 lần sai), ghi audit `uninstall_authorized/denied`.
- `POST /ipc/tray-heartbeat` — nhận thêm trường tùy chọn `foreground_app` / `foreground_exe` từ Tray UI (chỉ tên file `.exe`, NT2) làm nguồn bổ sung nhận diện ứng dụng tiền cảnh cho Windows Service ở Session 0.
- `GET /device/rewards` & `POST /device/rewards/{task_id}/submit` — Agent/Tray UI/Child App xem nhiệm vụ thưởng giờ và báo hoàn thành (IPC: `GET /ipc/rewards`, `POST /ipc/rewards/submit`).
- `GET /ipc/status?peek=1` — chế độ đọc trạng thái không tiêu thụ hàng đợi thông báo chặn/phản hồi phụ huynh dành cho cửa sổ `agent/src/child_app.py` khi chạy song song cùng `tray_ui.py`.
- `POST /ipc/enroll` `{code, server_url?, parent_password?, totp_code?}` — ghép đôi trực tiếp từ giao diện Desktop `child_app.py` không cần mở terminal; nếu thiết bị đã ghép đôi và `server_url` thay đổi, bắt buộc xác thực mật khẩu phụ huynh (+ mã TOTP nếu bật 2FA) với máy chủ hiện tại trước khi đổi máy chủ.
- WebSocket `/commands` bổ sung tín hiệu nội bộ `SYNC_POLICY` (không lưu bảng `pending_commands`) để Agent kéo ngay chính sách mới khi đổi luật, bật/tắt tạm nghỉ hoặc duyệt nhiệm vụ thưởng giờ.
- Khi phụ huynh duyệt "Xin thêm giờ" N phút, server gửi ⌈N/15⌉ lệnh `ADD_15_MIN`.

### 5.4. Endpoint phía Dashboard / phụ huynh
`GET /auth/csrf`, `POST /auth/login` (form hoặc JSON + CSRF + `totp_code` tùy chọn nếu đã bật 2FA), `POST /auth/logout`, `GET /auth/me`,
`GET /auth/totp/status`, `POST /auth/totp/setup`, `POST /auth/totp/enable`, `POST /auth/totp/disable`,
`GET|POST /children`, `GET /children/{id}/devices`, `POST /enroll/code`, `POST /devices/{id}/revoke`,
`GET|PUT /policies/{child_id}`, `POST /policies/{child_id}/pause`, `POST /policies/{child_id}/resume`,
`POST /commands/{device_id}`, `GET /reports/summary`, `GET /reports/export.csv`, `GET /requests`,
`POST /requests/{id}/decide`, `GET|POST /rewards`, `POST /rewards/{id}/submit`, `POST /rewards/{id}/decide`, `DELETE /rewards/{id}`,
`POST /children/{id}/wipe`, `GET /audit`, `GET /audit/verify`, `POST /admin/purge`, `POST /dashboard/admin/purge`.
Mọi thao tác ghi cần header `X-CSRF-Token` (hoặc trường form `csrf_token`) lấy từ phiên. Trang HTML của `/dashboard` (`/dashboard`, `/dashboard/policy`, `/dashboard/requests`, `/dashboard/rewards`, `/dashboard/reports`, `/dashboard/security`, `/child-view`) được server render từ template của TV3 với dữ liệu thật (`server/app/routers/web.py`).
