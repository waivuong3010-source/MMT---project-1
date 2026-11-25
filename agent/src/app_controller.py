"""Kiểm soát ứng dụng theo danh sách cho phép/chặn (tên tiến trình + SHA-256).

TODO:
- Quét tiến trình bằng psutil, tính SHA-256 của tệp thực thi để chống đổi tên .exe.
- Kết thúc tiến trình bị chặn và đẩy thông báo qua IPC để Tray UI hiển thị lý do (NT4).
"""
