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
