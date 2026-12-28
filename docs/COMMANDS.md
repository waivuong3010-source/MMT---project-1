# Tổng hợp các dòng lệnh chạy & demo đồ án OGK (OpenGuard Kids)

> Tài liệu tra cứu nhanh toàn bộ lệnh PowerShell dùng trong quá trình cài đặt, chạy **1 máy / 2 máy**, quay demo **M1–M6**, chạy kiểm thử và dọn dẹp hệ thống.  
> Đối chiếu nguồn chính thức tại [README.md](../README.md) và [agent/README_SERVICE.md](../agent/README_SERVICE.md).

---

## 0. Tài khoản Demo & Cổng mặc định

| Thành phần / Vai trò | Giá trị / Thông tin | Ghi chú |
| :--- | :--- | :--- |
| **Phụ huynh (`parent`)** | `parent_demo` / `OgkParent@2026` | 2 hồ sơ trẻ: Bé Minh (6–11), Bé An (12–15) |
| **Trẻ xem (`child-view`)** | `child_demo` / `OgkChild@2026!` | Chỉ xem dữ liệu & Audit Log của Bé Minh |
| **Quản trị (`admin`)** | `admin_demo` / `OgkAdmin@2026` | Xem toàn bộ, xóa dữ liệu quá hạn |
| **OGK-Server (HTTPS/WSS)** | `0.0.0.0:8443` | Dashboard `/login`, API docs `/docs` |
| **DNS Proxy (Agent)** | `127.0.0.1:53` (UDP) | Upstream mặc định `8.8.8.8` (`OGK_UPSTREAM_DNS`) |
| **IPC cục bộ (Service ↔ UI)** | `127.0.0.1:52111` | Kèm header `X-OGK-IPC-Token` |
| **HTTP/HTTPS Proxy (tùy chọn)** | `127.0.0.1:8888` | Mặc định tắt (`OGK_ENABLE_HTTP_PROXY=1` để bật) |

---

## 0.5. Chạy nhanh 1 lệnh & mở công khai qua Cloudflare Tunnel (Khuyến nghị demo nhiều máy / VM / điện thoại)
```powershell
cd "E:\MMT - PJ 1"

# Quick Tunnel (tự động tạo .venv, .env, cert, seed DB, chạy Server & mở https://xxxx.trycloudflare.com)
.\server\scripts\deploy_cloudflare.ps1

# Reset sạch CSDL demo hoặc đổi cổng cục bộ
.\server\scripts\deploy_cloudflare.ps1 -ResetDb -Port 9443

# Dùng tên miền cố định (Cloudflare Zero Trust Named Tunnel)
.\server\scripts\deploy_cloudflare.ps1 -TunnelToken "<CLOUDFLARE_ZERO_TRUST_TOKEN>"
```
> **Lưu ý:** Khi ghép đôi máy trẻ/VM vào link Cloudflare (`https://xxxx.trycloudflare.com`), **không tạo** tệp `agent\certs\ca.crt` tự ký trên máy trẻ để Agent xác thực bằng chứng chỉ TLS công khai chuẩn của Cloudflare. Nhấn `Ctrl+C` để dừng gọn cả `cloudflared` và `OGK-Server`.

---

## 1. Chạy trên 1 máy (Lab cục bộ `localhost`)

### 1.1. Cài đặt & chạy OGK-Server (Terminal 1)
```powershell
cd "E:\MMT - PJ 1\server"
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# Tạo .env và sinh 3 khóa bí mật (mở .env dán 3 dòng vừa in thay cho dòng "thay-bang-...")
Copy-Item .env.example .env
python -c "import secrets,base64;print('OGK_HMAC_SECRET='+secrets.token_hex(32));print('OGK_AES_KEY='+base64.urlsafe_b64encode(secrets.token_bytes(32)).decode());print('OGK_DEVICE_PEPPER='+secrets.token_hex(32))"

# Sinh chứng chỉ TLS lab cho localhost / 127.0.0.1 (lưu vào agent\certs\)
python ..\agent\scripts\gen_lab_certs.py

# Tạo SQLite WAL + 234 tên miền + tài khoản demo + dữ liệu mẫu
python -m seed.seed_data

# Chạy Server HTTPS (TLS 1.2+) tại https://localhost:8443
python run_server.py
```

### 1.2. Cài đặt & ghép đôi OGK-Agent (Terminal 2)
```powershell
cd "E:\MMT - PJ 1\agent"
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

- **Cách A — Chạy nhanh ở chế độ Console (không cài Service):**
  ```powershell
  # Đăng nhập https://localhost:8443/login -> chọn trẻ -> Tạo mã ghép đôi 8 ký tự
  python src\service.py --enroll <MA_8_KY_TU> --server https://localhost:8443
  python src\service.py --status
  python src\service.py --console
  ```

- **Cách B — Chạy chuẩn Windows Service (`LocalSystem`)** *(mở PowerShell **Run as Administrator**)*:
  ```powershell
  cd "E:\MMT - PJ 1\agent"
  .\.venv\Scripts\Activate.ps1

  # Thiết lập ACL C:\ProgramData\OGK-Agent và C:\ProgramData\OGK-Agent-IPC
  Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
  & ".\scripts\setup_programdata.ps1"

  # Ghép đôi (lưu vào C:\ProgramData\OGK-Agent\agent.db)
  python src\service.py --enroll <MA_8_KY_TU> --server https://localhost:8443
  python src\service.py --status

  # Cài đặt Service + SCM Recovery tự khởi động lại sau 5s + chạy Service
  python src\service.py install
  sc.exe failure OGKAgent reset= 86400 actions= restart/5000/restart/5000/restart/5000
  python src\service.py start
  ```

### 1.3. Chạy Tray UI & Child App (Terminal 3 — PowerShell quyền User thường)
```powershell
cd "E:\MMT - PJ 1\agent"
.\.venv\Scripts\Activate.ps1

# Bắt buộc giữ Tray UI chạy (tắt/ẩn > 45s thì Service tự dừng theo cơ chế chống lạm dụng F5)
python src\tray_ui.py
```
Mở thêm cửa sổ Child App song song (tùy chọn, dùng `--peek` để không xung đột watchdog):
```powershell
cd "E:\MMT - PJ 1\agent"
.\.venv\Scripts\Activate.ps1
python src\child_app.py --peek
```
Chạy xem thử UI độc lập khi chưa bật Service (Mock IPC):
```powershell
python src\tray_ui.py --demo
python src\child_app.py --demo
```

---

## 2. Chạy trên 2 máy qua LAN / VM

> **Phân vai:** **Máy 1** chạy `OGK-Server` + Dashboard; **Máy 2** (Windows 10/11) chạy `OGK-Agent` + `Tray UI`.  
> **Lưu ý:** Nếu dùng VMware/VirtualBox, đặt card mạng chế độ **Bridged** hoặc **Host-Only**; đảm bảo đồng hồ 2 máy không lệch quá **2 phút**.

### 2.1. Trên Máy 1 (OGK-Server)
```powershell
# 1) Lấy IPv4 LAN của Máy 1 (ví dụ: 192.168.1.10)
ipconfig

# 2) Cài môi trường & cấu hình .env (nếu chưa làm ở mục 1.1)
cd "E:\MMT - PJ 1\server"
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
python -c "import secrets,base64;print('OGK_HMAC_SECRET='+secrets.token_hex(32));print('OGK_AES_KEY='+base64.urlsafe_b64encode(secrets.token_bytes(32)).decode());print('OGK_DEVICE_PEPPER='+secrets.token_hex(32))"

# 3) Sinh lại chứng chỉ TLS kèm SAN là IP LAN của Máy 1 (thay IP thực tế)
python ..\agent\scripts\gen_lab_certs.py --ip 192.168.1.10

# 4) Seed dữ liệu & chạy Server (mặc định lắng nghe 0.0.0.0:8443)
python -m seed.seed_data
python run_server.py
```
Mở cổng Firewall `8443` trên Máy 1 (PowerShell **Run as Administrator**):
```powershell
New-NetFirewallRule -DisplayName "OGK-Server 8443" -Direction Inbound -Protocol TCP -LocalPort 8443 -Action Allow
```
Mở trình duyệt vào `https://localhost:8443/login` (hoặc `https://192.168.1.10:8443/login`), đăng nhập `parent_demo` / `OgkParent@2026` và bấm **Tạo mã ghép đôi (8 ký tự)**.

### 2.2. Chép chứng chỉ công khai từ Máy 1 sang Máy 2
Copy **chỉ 2 tệp** từ `agent\certs\` của Máy 1 sang `agent\certs\` của Máy 2:
- `agent\certs\ca.crt`
- `agent\certs\server.crt`

*(Không copy `ca.key`, `server.key` hay `server\.env` sang Máy 2; `hmac_secret` được Server tự cấp qua HTTPS khi ghép đôi).*

### 2.3. Trên Máy 2 (OGK-Agent — Windows 10/11)
```powershell
cd "<THU_MUC_DU_AN>\agent"
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# Kiểm tra thông mạng tới cổng 8443 của Máy 1 (TcpTestSucceeded phải là True)
Test-NetConnection -ComputerName 192.168.1.10 -Port 8443
```
Chạy trong PowerShell **Run as Administrator** (nếu cài Windows Service):
```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
& ".\scripts\setup_programdata.ps1"

python src\service.py --enroll <MA_8_KY_TU> --server https://192.168.1.10:8443
python src\service.py --status

python src\service.py install
sc.exe failure OGKAgent reset= 86400 actions= restart/5000/restart/5000/restart/5000
python src\service.py start
```
*(Nếu chạy nhanh `--console` bằng quyền User thường: bỏ `setup_programdata.ps1`/`install`/`start`, chạy `python src\service.py --enroll <MA_8_KY_TU> --server https://192.168.1.10:8443` rồi `python src\service.py --console`).*

Cuối cùng mở PowerShell **quyền User thường** chạy Tray UI:
```powershell
cd "<THU_MUC_DU_AN>\agent"
.\.venv\Scripts\Activate.ps1
python src\tray_ui.py
```
*(Nếu mạng nội bộ/trường học chặn `8.8.8.8`, đặt biến môi trường `$env:OGK_UPSTREAM_DNS = "<IP_DNS_LAN>"` hoặc ghi `OGK_UPSTREAM_DNS=<IP_DNS_LAN>` vào `C:\ProgramData\OGK-Agent\agent.env` trước khi chạy Agent).*

---

## 3. Lệnh phục vụ quay Demo & Kiểm chứng kỹ thuật (M1–M6, Tests)

### 3.1. Kiểm tra DNS Proxy, SafeSearch, Whitelist NT6 & ACL `ProgramData`
```powershell
# Chặn tên miền nhóm Games / mô phỏng (trả NXDOMAIN + popup giải thích NT4)
nslookup roblox.com 127.0.0.1
nslookup restricted-sim-01.test 127.0.0.1

# Chặn điểm cuối DoH
nslookup dns.google 127.0.0.1

# Whitelist vĩnh viễn NT6 (luôn phân giải bình thường)
nslookup tongdai111.vn 127.0.0.1
nslookup moet.gov.vn 127.0.0.1

# Cưỡng chế SafeSearch (trả CNAME forcesafesearch.google.com)
nslookup www.google.com 127.0.0.1

# Kiểm tra DNS card mạng đang bị khóa ở 127.0.0.1
netsh interface ipv4 show dnsservers

# Kiểm tra ACL ProgramData (chạy ở PowerShell User thường -> phải bị từ chối)
New-Item "C:\ProgramData\OGK-Agent\test.txt" -ItemType File
icacls "C:\ProgramData\OGK-Agent"
```

### 3.2. Tạo file `.exe` đổi tên & lấy SHA-256 test AppController
```powershell
# Tạo bản sao an toàn để test chặn theo SHA-256 khi đổi tên
New-Item -ItemType Directory -Path "C:\Temp" -Force | Out-Null
Copy-Item "C:\Windows\System32\charmap.exe" "C:\Temp\notepad_renamed.exe" -Force

# In mã SHA-256 chữ thường để dán vào Dashboard -> Ứng dụng bị chặn
(Get-FileHash "C:\Temp\notepad_renamed.exe" -Algorithm SHA256).Hash.ToLower()
```

### 3.3. Chạy script thực nghiệm M3, M6 & đo hiệu năng M4
*(Chạy khi `OGK-Server` và `OGK-Agent` + `Tray UI` đang mở).*
```powershell
cd "E:\MMT - PJ 1\agent"
.\.venv\Scripts\Activate.ps1

# Thực nghiệm M3 (ACL, DoH, DoT, đổi tên SHA-256) & M6 (mô phỏng lùi đồng hồ -3 giờ)
# Nếu chạy theo Service (ProgramData):
python scripts\verify_m3_m6.py --server-url https://192.168.1.10:8443 --db-path "C:\ProgramData\OGK-Agent\agent.db"
# Nếu chạy 1 máy chế độ --console (DB ở agent\data\agent.db):
python scripts\verify_m3_m6.py

# Đo hiệu năng M4 (N = 35 mẫu mỗi phép đo: CPU, RAM, DNS p50/p95, Policy Sync)
python scripts\benchmark_m4.py --server-url https://192.168.1.10:8443 --db-path "C:\ProgramData\OGK-Agent\agent.db"
# Hoặc mặc định 1 máy localhost:
python scripts\benchmark_m4.py
```

### 3.4. Chạy bộ kiểm thử tự động (`pytest`) & Preview Dashboard
```powershell
# Chạy toàn bộ Unit & Integration tests (từ thư mục gốc dự án)
cd "E:\MMT - PJ 1"
.\server\.venv\Scripts\Activate.ps1
# (Nếu là venv mới tinh, cài thêm phụ thuộc agent: pip install -r agent\requirements.txt)
pytest tests/ -v

# Chạy preview Dashboard độc lập không cần OGK-Server (http://127.0.0.1:8000)
python dashboard\preview_server.py
```

### 3.5. Tắt DNS-over-HTTPS (DoH) trên Chrome / Edge (PowerShell Admin)
```powershell
# Tắt DoH
New-Item -Path "HKLM:\SOFTWARE\Policies\Google\Chrome" -Force | Out-Null
New-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Google\Chrome" -Name "DnsOverHttpsMode" -Value "off" -PropertyType String -Force
New-Item -Path "HKLM:\SOFTWARE\Policies\Microsoft\Edge" -Force | Out-Null
New-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Edge" -Name "DnsOverHttpsMode" -Value "off" -PropertyType String -Force

# Hoàn nguyên sau khi kiểm thử xong
Remove-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Google\Chrome" -Name "DnsOverHttpsMode" -ErrorAction SilentlyContinue
Remove-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Edge" -Name "DnsOverHttpsMode" -ErrorAction SilentlyContinue
```

---

## 4. Lệnh quản lý, gỡ bỏ & reset sạch sau khi test

### 4.1. Dừng / khởi động lại / gỡ Windows Service (PowerShell Admin)
```powershell
cd "<THU_MUC_DU_AN>\agent"
.\.venv\Scripts\Activate.ps1

python src\service.py stop
python src\service.py start
python src\service.py restart
python src\service.py remove
```

### 4.2. Khôi phục DNS card mạng nếu Windows bị kẹt ở `127.0.0.1` (PowerShell Admin)
```powershell
# Xem tên card mạng đang dùng (ví dụ "Wi-Fi" hoặc "Ethernet")
netsh interface show interface

# Trả DNS về tự động (DHCP)
netsh interface ipv4 set dnsservers name="Wi-Fi" source=dhcp
```

### 4.3. Reset dữ liệu Server / Agent để test lại từ đầu
```powershell
# Reset toàn bộ CSDL OGK-Server và nạp lại dữ liệu mẫu
cd "E:\MMT - PJ 1\server"
.\.venv\Scripts\Activate.ps1
python -m seed.seed_data --reset

# Đóng rule Firewall cổng 8443 trên Máy 1 (PowerShell Admin, sau khi demo xong)
Remove-NetFirewallRule -DisplayName "OGK-Server 8443" -ErrorAction SilentlyContinue
```
Để xóa trạng thái ghép đôi cục bộ của Agent trên Máy 2 (dừng Service/Console trước khi xóa, chạy PowerShell Admin nếu xóa trong `ProgramData`):
```powershell
Remove-Item "C:\ProgramData\OGK-Agent\agent.db*" -Force -ErrorAction SilentlyContinue
Remove-Item "<THU_MUC_DU_AN>\agent\data\agent.db*" -Force -ErrorAction SilentlyContinue
```
