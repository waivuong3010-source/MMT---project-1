# Kiểm thử tự động (`/tests`)

## Yêu cầu tối thiểu (Mục 8)
- `tests/unit/`: Tối thiểu **15 unit test** (kiểm tra logic đếm giờ, monotonic clock, HMAC policy, đối chiếu SHA-256, DNS filter, whitelist NT6, RBAC/IDOR, v.v.).
- `tests/integration/`: Tối thiểu **5 kịch bản tích hợp** (Enrollment, Heartbeat + Policy sync, WebSocket lệnh khẩn, Offline event queue & idempotency, Xóa dữ liệu toàn phần).
- `tests/screenshots/`: Ảnh chụp kết quả chạy bộ kiểm thử.
