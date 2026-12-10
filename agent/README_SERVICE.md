# Hướng dẫn cài đặt OGK-Agent dưới dạng Windows Service

> Yêu cầu: Chạy trên Windows 10/11 (x64) với quyền Administrator khi cài đặt. Tài khoản trẻ sử dụng hằng ngày **không** thuộc nhóm `Administrators`.

## 1. Cài đặt môi trường & Sinh chứng chỉ TLS Lab
```powershell
cd agent
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python scripts\gen_lab_certs.py
```

## 2. Thiết lập thư mục dữ liệu cục bộ & ACL (`ProgramData`)
Mở PowerShell **Run as Administrator** và chạy:
```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
& ".\scripts\setup_programdata.ps1"
```
Hoặc chạy thủ công:
```powershell
mkdir "C:\ProgramData\OGK-Agent" -Force
icacls "C:\ProgramData\OGK-Agent" /inheritance:r
icacls "C:\ProgramData\OGK-Agent" /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F"
```

## 3. Đăng ký Windows Service (`LocalSystem`) & Recovery Options
Chạy trong PowerShell **Run as Administrator**:
```powershell
python src\service.py install
sc.exe failure OGKAgent reset= 86400 actions= restart/5000/restart/5000/restart/5000
python src\service.py start
```
*(Để gỡ cài đặt khi test: `python src\service.py stop` → `python src\service.py remove`).*

## 4. Khởi chạy Tray UI trong phiên người dùng (User Session)
- Tray UI bắt buộc phải hiển thị icon ở khay hệ thống (NT1 & cơ chế chống lạm dụng F5: nếu Tray UI ngừng gửi heartbeat, Service `OGKAgent` sẽ tự dừng).
- Chạy `python src\tray_ui.py` ở phiên đăng nhập của trẻ (hoặc cấu hình Task Scheduler `At log on` cho người dùng).
