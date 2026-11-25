"""Entrypoint FastAPI cho OGK-Server.

TODO:
- Khởi tạo ứng dụng FastAPI, mount dashboard templates & static files.
- Đăng ký middleware: rate limit theo IP, CSRF protection, security headers.
- Kết nối các routers: auth, enroll, policy, events, commands (WebSocket), reports, audit.
- Đăng ký tác vụ định kỳ xóa dữ liệu sự kiện quá 90 ngày (F3).
"""
