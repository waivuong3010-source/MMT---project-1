# Hướng dẫn cài đặt & vận hành OGK-Agent trên Windows

> Yêu cầu: Chạy trên Windows 10/11 (x64) với quyền Administrator khi cài đặt dịch vụ. Tài khoản trẻ sử dụng hằng ngày **không** thuộc nhóm `Administrators`.

## 1. Cài đặt môi trường & Chứng chỉ TLS Lab
```powershell
cd agent
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
# Chỉ chạy nếu chưa có agent\certs\ca.crt và server.crt:
python scripts\gen_lab_certs.py
# Nếu Server và Agent chạy khác máy (vd. Server trên Host, Agent trên VM), thêm IP/hostname vào SAN:
python scripts\gen_lab_certs.py --ip <IP_SERVER>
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

## 3. Ghép đôi thiết bị (Enrollment) với OGK-Server
1. Đăng nhập Dashboard Phụ huynh (`https://localhost:8443/login`), chọn hồ sơ trẻ và bấm **Tạo mã ghép đôi (8 ký tự)**.
2. Trong PowerShell **Run as Administrator**, nạp đúng khóa `OGK_HMAC_SECRET` từ `server\.env` (hoặc `server\data\dev_secrets.env`) và chạy lệnh ghép đôi:
```powershell
cd agent
.\.venv\Scripts\Activate.ps1
python src\service.py --enroll <MA_8_KY_TU> --server https://localhost:8443 --hmac-secret "<OGK_HMAC_SECRET_CUA_SERVER>"
python src\service.py --status
```
*(Khóa, URL Server, mã ghim SHA-256 của `server.crt` và token thiết bị sẽ được lưu an toàn trong `C:\ProgramData\OGK-Agent\agent.db` để Windows Service `LocalSystem` tự dùng khi khởi động.)*

## 4. Cài đặt & chạy Windows Service (`LocalSystem`) + Recovery Options
Chạy trong PowerShell **Run as Administrator**:
```powershell
python src\service.py install
sc.exe failure OGKAgent reset= 86400 actions= restart/5000/restart/5000/restart/5000
python src\service.py start
```
- Trỏ DNS giao diện mạng (Wi-Fi/Ethernet) về `127.0.0.1` khi kiểm thử DNS Proxy thực tế (hoặc cấu hình khôi phục DHCP khi dừng test). Khi chạy ở chế độ Windows Service (`LocalSystem`), `NetworkDnsGuard` (`OGK_ENABLE_NETWORK_DNS_GUARD=1`) tự sao lưu DNS gốc, khóa DNS card mạng về `127.0.0.1` và bật bộ lọc WFP động chặn truy vấn trực tiếp cổng `53`/`853` từ tiến trình khác, rồi hoàn nguyên DNS ban đầu khi Service dừng sạch.
- *(Tùy chọn F2 — lọc theo đường dẫn URL `blocked_url_paths`)*: Proxy HTTP/HTTPS cục bộ (`127.0.0.1:8888`) mặc định **tắt**. Đặt `OGK_ENABLE_HTTP_PROXY=1` (và `OGK_ENABLE_HTTPS_INSPECTION=1` nếu cần HTTPS) trong `C:\ProgramData\OGK-Agent\agent.env`, sau đó trỏ HTTP/HTTPS Proxy của Windows/trình duyệt về `127.0.0.1:8888`.
- *(Gỡ cài đặt khi test: `python src\service.py stop` → `python src\service.py remove`).*

### Chạy thử nhanh ở chế độ Console (không cần cài Windows Service)
Nếu chưa cài Service, mở PowerShell **Run as Administrator** (để mở được DNS Proxy cổng `53` và khóa DNS card mạng) và chạy:
```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
# Bật tự khóa DNS card mạng + WFP chống vượt cổng 53/853 và khóa màn hình Windows thật (mặc định bật sẵn trong Windows Service)
$env:OGK_ENABLE_NETWORK_DNS_GUARD = "1"
$env:OGK_ENABLE_OS_LOCK = "1"
# (Tùy chọn: nếu trước đó đã --enroll ở PowerShell thường, trỏ đúng DB cục bộ để không phải ghép đôi lại)
# $env:OGK_DB_PATH = "$PWD\data\agent.db"
ipconfig /flushdns
python src\service.py --console
```
*(Nhấn `Ctrl+C` để dừng sạch và tự hoàn nguyên DNS gốc về DHCP. Nếu chạy bằng tài khoản thường không Admin, Agent sẽ tự dùng DB tạm tại `agent\data\agent.db` và bỏ qua cổng DNS `53`/WFP.)*

## 5. Khởi chạy Tray UI trong phiên người dùng (User Session)
- Tray UI bắt buộc phải hiển thị icon ở khay hệ thống (NT1 & cơ chế chống lạm dụng F5: nếu Tray UI tắt hoặc ẩn icon > 45 giây, Service `OGKAgent` sẽ tự dừng).
- Chạy trong phiên người dùng (mặc định kết nối `http://127.0.0.1:52111` và tự đọc token từ `C:\ProgramData\OGK-Agent-IPC\ipc_token.txt` hoặc `agent\data\ipc_token.txt`; có thể chỉ định thủ công qua `OGK_IPC_TOKEN`):
```powershell
python src\tray_ui.py
# Hoặc truyền token thủ công từ lệnh `python src\service.py --status`:
$env:OGK_IPC_TOKEN = "<IPC_TOKEN_TU_LENH_STATUS>"
python src\tray_ui.py
```
*(Nếu cấu hình tự động cùng Windows Service, đặt `OGK_IPC_TOKEN` vào `C:\ProgramData\OGK-Agent\agent.env` cho Service và Task Scheduler `At log on` cho phiên người dùng.)*

## 6. Khuyến nghị tắt DNS-over-HTTPS (DoH) bằng chính sách trình duyệt (F2)
Ngoài việc DNS Proxy trả `NXDOMAIN` cho tên miền canary (`use-application-dns.net`, `mask.icloud.com`) và chặn các endpoint DoH phổ biến, khuyến nghị tắt *Secure DNS* trên trình duyệt của tài khoản trẻ (PowerShell **Run as Administrator**) để tránh trình duyệt tự dùng DoH qua địa chỉ IP cứng:
```powershell
# Google Chrome
New-Item -Path "HKLM:\SOFTWARE\Policies\Google\Chrome" -Force | Out-Null
New-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Google\Chrome" -Name "DnsOverHttpsMode" -Value "off" -PropertyType String -Force

# Microsoft Edge
New-Item -Path "HKLM:\SOFTWARE\Policies\Microsoft\Edge" -Force | Out-Null
New-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Edge" -Name "DnsOverHttpsMode" -Value "off" -PropertyType String -Force
```
Sau khi đặt khóa, khởi động lại trình duyệt và kiểm tra tại `chrome://policy` hoặc `edge://policy` (phải thấy `DnsOverHttpsMode = off`). Để hoàn nguyên sau khi kết thúc kiểm thử:
```powershell
Remove-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Google\Chrome" -Name "DnsOverHttpsMode" -ErrorAction SilentlyContinue
Remove-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Edge" -Name "DnsOverHttpsMode" -ErrorAction SilentlyContinue
```
