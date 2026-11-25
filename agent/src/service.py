"""Windows Service entrypoint (LocalSystem) cho OGK-Agent.

TODO:
- Hiện thực lớp dịch vụ dùng pywin32 (win32serviceutil.ServiceFramework).
- Khởi chạy Policy Enforcer, Screen-time Counter, App Controller, DNS Proxy (127.0.0.1:53).
- Kiểm tra trạng thái Tray UI: nếu không thể hiển thị biểu tượng khay hệ thống -> tự dừng (F5 chống lạm dụng).
"""
