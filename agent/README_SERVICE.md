# Hướng dẫn cài đặt OGK-Agent dưới dạng Windows Service

> Yêu cầu: Chạy trên Windows 10/11 (x64) với quyền Administrator khi cài đặt. Tài khoản trẻ sử dụng hằng ngày **không** thuộc nhóm `Administrators`.

## 1. Cài đặt môi trường
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## 2. Thiết lập thư mục dữ liệu cục bộ & ACL (`ProgramData`)
- Tạo thư mục `C:\ProgramData\OGK-Agent`
- Thiết lập ACL chỉ cho phép `SYSTEM` và `Administrators` có quyền ghi (`icacls`).
- *TODO: Bổ sung câu lệnh `icacls` cụ thể sau khi hoàn thiện script cài đặt.*

## 3. Đăng ký Windows Service (`LocalSystem`) & Recovery Options
```powershell
# TODO: Cài đặt service bằng pywin32
# python src/service.py install
# sc.exe failure OGKAgent reset= 86400 actions= restart/5000/restart/5000/restart/5000
# python src/service.py start
```

## 4. Khởi chạy Tray UI trong phiên người dùng (User Session)
- Tray UI bắt buộc phải hiển thị icon ở khay hệ thống (NT1 & cơ chế chống lạm dụng F5).
- *TODO: Bổ sung lệnh chạy `tray_ui.py` hoặc Task Scheduler khi user đăng nhập.*
