"""Đồng bộ với OGK-Server qua HTTPS (TLS 1.2+ & cert pinning) và WebSocket.

TODO:
- Enrollment bằng mã 8 ký tự + device fingerprint.
- Heartbeat 60s và tải policy khi lệch version.
- WebSocket nhận lệnh khẩn (< 5s): khóa ngay, mở khóa, cộng 15 phút, xóa dữ liệu cục bộ.
- Đẩy lô sự kiện ngoại tuyến kèm idempotency_key.
"""
