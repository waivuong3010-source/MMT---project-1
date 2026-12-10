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
  "blocked_categories": ["social", "adult_sim"],
  "custom_blocked_domains": [],
  "permanent_whitelist_domains": ["111.gov.vn"],
  "safesearch_enforced": true,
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
| `issued_at` | Thời điểm server ký (UTC ISO) | Tùy chọn: hiển thị/ghi log |

- `blocked_categories` nhận: `education`, `entertainment`, `social`, `games`, `adult_sim` (không phù hợp lứa tuổi — chỉ tên miền mô phỏng), `uncategorized` và nhãn phụ `gambling_sim`, `doh_bypass`. Không cho phép chặn `education`.
- Canonical HMAC: `json.dumps(policy_bỏ_signature, sort_keys=True, separators=(",", ":"), ensure_ascii=False)` — **trùng** `agent/src/policy_enforcer.canonical_policy_bytes`. Khóa: biến môi trường `OGK_HMAC_SECRET` giống nhau ở cả hai phía.

### 5.2. Phản hồi các endpoint đồng bộ
- `POST /enroll` → `{device_id, child_id, policy_id, latest_policy_version, access_token, refresh_token, token_type, expires_in}`.
- `POST /enroll/refresh` `{refresh_token}` → cặp token mới (token cũ bị thu hồi — xoay vòng). Access token hết hạn sau 15 phút → server trả 401, Agent cần gọi refresh.
- `POST /heartbeat` → `{latest_policy_version, policy_id, server_utc_ts (epoch giây, float), clock_skew_sec, clock_skew_warning, next_heartbeat_sec, pending_commands:[{command_id, action, issued_at}]}`.
- `POST /events` → `{ok, accepted, duplicates, rejected}`; tối đa 500 sự kiện/lô; sự kiện có `ts` hỏng, cũ hơn 90 ngày hoặc ở tương lai > 1 ngày bị bỏ qua từng cái (`rejected`) thay vì từ chối cả lô; trường ngoài lược đồ F3 → 422. `device_id`/`child_id` được server lấy từ token.
- `WS /commands` (header `Authorization: Bearer <access>`) → mỗi tin nhắn `{command_id, action, issued_at}`; lệnh tồn được gửi ngay khi kết nối; đóng mã `4401` khi token sai/thiết bị bị thu hồi.

### 5.3. Endpoint mới cho Agent / Tray UI (NT3, F4)
- `POST /device/requests` `{kind: "extra_time"|"false_positive", requested_minutes?, subject?, reason}` — Service chuyển tiếp yêu cầu từ IPC `/ipc/requests/*` lên server.
- `GET /device/requests` — Agent lấy phản hồi của phụ huynh (`status`, `parent_note`) để hiển thị trên Tray UI.
- `POST /device/uninstall` `{parent_password, reason}` — xác minh mật khẩu phụ huynh, ghi audit `uninstall_authorized/denied`.
- Khi phụ huynh duyệt "Xin thêm giờ" N phút, server gửi ⌈N/15⌉ lệnh `ADD_15_MIN`.

### 5.4. Endpoint phía Dashboard / phụ huynh
`GET /auth/csrf`, `POST /auth/login` (form hoặc JSON + CSRF), `POST /auth/logout`, `GET /auth/me`, `GET|POST /children`,
`GET /children/{id}/devices`, `POST /enroll/code`, `POST /devices/{id}/revoke`, `GET|PUT /policies/{child_id}`,
`POST /commands/{device_id}`, `GET /reports/summary`, `GET /reports/export.csv`, `GET /requests`,
`POST /requests/{id}/decide`, `POST /children/{id}/wipe`, `GET /audit`, `POST /admin/purge`.
Mọi thao tác ghi cần header `X-CSRF-Token` (hoặc trường form `csrf_token`) lấy từ phiên. Trang HTML của `/dashboard` được server render từ template của TV3 với dữ liệu thật (`server/app/routers/web.py`).
