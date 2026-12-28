# Ứng dụng hỗ trợ quản lý việc sử dụng máy tính của trẻ em (OGK)

> *"Công cụ đồng hành, không phải phần mềm theo dõi lén"*

## 1. Cấu trúc thư mục
```text
├── agent/          # OGK-Agent (Windows Service + DNS Proxy + App Controller + Tray UI)
├── server/         # OGK-Server (FastAPI + SQLite WAL + WebSocket + Seed)
├── dashboard/      # Giao diện web Phụ huynh & Màn hình minh bạch cho Trẻ
├── tests/          # Unit tests (>= 15) & Integration tests (>= 5) + ảnh chụp kết quả
├── docs/           # BaoCao.docx, BaoCaoKyThuatMang.pdf, PRIVACY.md, THREATMODEL.md, AI_USAGE.md
├── demo/           # video.mp4 (5–7 phút)
└── README.md       # Hướng dẫn cài đặt trên máy sạch trong <= 15 phút
```

## 2. Yêu cầu môi trường
- **Agent:** Windows 10/11 (x64), Python 3.11+
- **Server:** Python 3.11+ (FastAPI, Uvicorn, SQLAlchemy, SQLite)

## 3. Tài khoản Demo (tạo bởi `python -m seed.seed_data`, chỉ dùng trong lab)
| Vai trò | Tên đăng nhập | Mật khẩu | Ghi chú |
| :--- | :--- | :--- | :--- |
| Phụ huynh (`parent`) | `parent_demo` | `OgkParent@2026` | Có 2 hồ sơ trẻ: Bé Minh (6–11), Bé An (12–15) |
| Góc nhìn trẻ (`child-view`) | `child_demo` | `OgkChild@2026!` | Chỉ xem dữ liệu & nhật ký luật của Bé Minh |
| Quản trị (`admin`) | `admin_demo` | `OgkAdmin@2026` | Xem toàn bộ, chạy xóa dữ liệu quá hạn |

## 4. Hướng dẫn cài đặt nhanh trên máy mới (Mục tiêu <= 15 phút)
### 4.1. Cài đặt và chạy OGK-Server trên máy mới

**Chuẩn bị chung (trên máy sạch):**
1. Cài đặt **Git** và **Python 3.11+** (khi cài Python trên Windows, nhớ tick **Add python.exe to PATH**).
2. Clone mã nguồn về máy:
   ```powershell
   git clone https://github.com/waivuong3010-source/MMT---project-1.git
   cd MMT---project-1
   ```

#### Cách A — Chạy tự động 1 lệnh + mở công khai qua Cloudflare Tunnel (Windows, khuyến nghị cho demo nhiều máy / VM / điện thoại)
Script [server/scripts/deploy_cloudflare.ps1](server/scripts/deploy_cloudflare.ps1) sẽ tự động làm toàn bộ các bước: tạo `server\.venv`, cài thư viện, sinh 3 khóa bí mật thật trong `server\.env`, sinh chứng chỉ TLS lab, seed CSDL SQLite, khởi chạy `OGK-Server` (HTTPS) và mở link công khai `https://xxxx.trycloudflare.com` kèm sẵn lệnh `--enroll` cho máy trẻ/VM.

```powershell
# Chạy tại thư mục gốc repo (cho phép chạy script .ps1 trong phiên PowerShell hiện tại)
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\server\scripts\deploy_cloudflare.ps1
```
- Tùy chọn hữu ích:
  - Reset sạch CSDL demo: `.\server\scripts\deploy_cloudflare.ps1 -ResetDb`
  - Đổi cổng lắng nghe cục bộ: `.\server\scripts\deploy_cloudflare.ps1 -Port 9443`
  - Dùng domain cố định (Cloudflare Zero Trust Named Tunnel): `.\server\scripts\deploy_cloudflare.ps1 -TunnelToken "<TOKEN>"`
- Nhấn `Ctrl+C` để dừng gọn cả Cloudflare Tunnel lẫn OGK-Server.
- **Lưu ý khi nối máy trẻ / VM vào link Cloudflare:** Trên máy trẻ / VM **không tạo** file `agent\certs\ca.crt` tự ký để Agent xác thực chứng chỉ TLS công khai của Cloudflare.

#### Cách B — Cài đặt và chạy thủ công (Local / mạng LAN)
Thực hiện trên **Windows PowerShell** (trên Linux/macOS thay `.\.venv\Scripts\Activate.ps1` bằng `source .venv/bin/activate` và dấu `\` bằng `/`):
```powershell
cd server

# 1) Tạo môi trường ảo và cài dependencies
python -m venv .venv
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# 2) Tạo server\.env và tự sinh 3 khóa bí mật thật (server từ chối chạy nếu còn giá trị mẫu "thay-bang-...")
Copy-Item .env.example .env
python -c "import secrets,base64,pathlib; p=pathlib.Path('.env'); t=p.read_text(encoding='utf-8'); t=t.replace('thay-bang-chuoi-hex-64-ky-tu',secrets.token_hex(32)).replace('thay-bang-base64-32-byte',base64.urlsafe_b64encode(secrets.token_bytes(32)).decode()).replace('thay-bang-chuoi-ngau-nhien',secrets.token_hex(32)); p.write_text(t,encoding='utf-8'); print('Đã tạo khóa thật trong server/.env')"

# 3) Sinh chứng chỉ TLS lab (Root CA + server.crt cho localhost/127.0.0.1) vào agent\certs
python ..\agent\scripts\gen_lab_certs.py

# 4) Tạo CSDL SQLite (WAL) + 234 tên miền phân loại + tài khoản demo + dữ liệu mẫu
#    (thêm --reset nếu muốn xóa và tạo lại CSDL từ đầu)
python -m seed.seed_data

# 5) Chạy server HTTPS (TLS 1.2+) tại https://0.0.0.0:8443
python run_server.py
```
- Mở `https://localhost:8443/login` (trình duyệt cần tin cậy `agent\certs\ca.crt`, hoặc chọn *Advanced → Proceed* khi thử trong lab).
- Tài liệu API tương tác (Swagger UI): `https://localhost:8443/docs`.
- Tùy chọn chạy khác:
  - Đổi cổng: `python run_server.py --port 9443`
  - Chạy HTTP thuần chỉ để debug cục bộ: đặt `OGK_COOKIE_SECURE=false` trong `server\.env` rồi chạy `python run_server.py --insecure-http`.
- Khi Agent ghép đôi (`--enroll`), OGK-Server sẽ cấp phát tự động khóa `hmac_secret` qua kênh TLS được ghim chứng chỉ (vẫn có thể ghi đè thủ công bằng `OGK_HMAC_SECRET` nếu muốn).

**Xử lý nhanh lỗi thường gặp trên máy mới:**
- *PowerShell báo lỗi không cho chạy `Activate.ps1` hoặc `.ps1`:* chạy `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` trước.
- *Server báo `OGK_HMAC_SECRET vẫn là giá trị mẫu`:* chạy lại bước 2 ở Cách B để thay 3 khóa thật vào `server\.env`.
- *Cổng `8443` đang bị chiếm:* đổi sang cổng khác bằng `--port 9443` (hoặc `-Port 9443` với script Cloudflare).
- *Truy cập từ máy khác trong cùng mạng LAN:* mở cổng TCP `8443` trên Windows Firewall hoặc dùng **Cách A (Cloudflare Tunnel)** để không cần cấu hình tường lửa / NAT.

### 4.2. Cài đặt và chạy OGK-Agent trên máy của trẻ (Windows 10/11)
Xem thêm hướng dẫn cài Windows Service (`LocalSystem`) tại [agent/README_SERVICE.md](agent/README_SERVICE.md).

#### Bước 1 — Cài đặt môi trường Python cho Agent
Mở PowerShell tại thư mục `agent`:
```powershell
cd agent
python -m venv .venv
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```
*(Nếu dùng Cloudflare Tunnel ở Cách A mục 4.1, **không cần** tạo hay chép `agent\certs\ca.crt`. Nếu nối trực tiếp bằng IP LAN `https://<IP_SERVER>:8443`, chép 2 tệp công khai `ca.crt` và `server.crt` từ máy Server vào `agent\certs\` — tuyệt đối không chép `ca.key`, `server.key`.)*

#### Bước 2 — Ghép đôi thiết bị & chạy OGK-Agent (Cửa sổ 1 — PowerShell **Run as Administrator**)
> Mở PowerShell **Run as Administrator** để Agent mở được cổng DNS `127.0.0.1:53`, tự khóa DNS card mạng (`NetworkDnsGuard`) và khóa màn hình Windows thật (`OGK_ENABLE_OS_LOCK`).

```powershell
cd agent
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1

# 1) Đăng nhập Dashboard Phụ huynh (<URL_SERVER>/login) -> chọn hồ sơ trẻ -> bấm "Tạo mã ghép đôi 8 ký tự"
#    Sau đó chạy ghép đôi (Server tự đồng bộ khóa HMAC qua HTTPS; thêm --device-name "Ten-May" nếu muốn):
python src\service.py --enroll <MA_8_KY_TU> --server <URL_SERVER>
#    Ví dụ với Cloudflare Tunnel:
#    python src\service.py --enroll AB12CD34 --server https://xxxx.trycloudflare.com

# 2) Kiểm tra lại trạng thái (phải thấy Device ID mới và Policy Version >= 1):
python src\service.py --status

# 3) Bật khóa DNS card mạng + WFP chống vượt rào và bật khóa màn hình Windows thật, rồi chạy Agent:
$env:OGK_ENABLE_NETWORK_DNS_GUARD = "1"
$env:OGK_ENABLE_OS_LOCK = "1"
#    (Nếu bước --enroll trước đó lỡ chạy ở PowerShell quyền thường thì trỏ lại đúng DB cục bộ để khỏi enroll lại):
#    $env:OGK_DB_PATH = "$PWD\data\agent.db"
ipconfig /flushdns
python src\service.py --console
```
Giữ nguyên cửa sổ này đang chạy (khi thấy dòng `OGK-Agent console đang chạy (IPC http://127.0.0.1:52111, ...)` là sẵn sàng).
- *(Hoặc cài chạy nền bằng Windows Service `LocalSystem`: xem mục 2–4 trong [agent/README_SERVICE.md](agent/README_SERVICE.md); ở chế độ Service, cả `OGK_ENABLE_NETWORK_DNS_GUARD` và `OGK_ENABLE_OS_LOCK` đều tự bật mặc định).*
- **Khi dừng test:** Nhấn **`Ctrl+C`** trong cửa sổ `service.py --console` để `NetworkDnsGuard` tự hoàn nguyên DNS card mạng về DHCP.

#### Bước 3 — Mở Tray UI & Child App (Cửa sổ 2 — PowerShell **quyền User thường**, không cần Admin)
Mở **sau khi** Cửa sổ 1 đã chạy xong:
```powershell
cd agent
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1

# Bắt buộc giữ Tray UI chạy (nếu tắt/ẩn icon > 45 giây, Agent sẽ tự dừng theo cơ chế chống lạm dụng F5):
python src\tray_ui.py
```
- Nếu muốn mở thêm màn hình chính **Child App** song song với Tray UI, mở thêm 1 cửa sổ PowerShell thường khác và truyền cờ **`--peek`** để không xung đột watchdog:
  ```powershell
  python src\child_app.py --peek
  ```
- *(Hoặc chạy chế độ demo độc lập với Mock IPC khi chưa bật Agent: `python src\tray_ui.py --demo` / `python src\child_app.py --demo`).*

#### Bước 4 — Tắt Secure DNS (DoH) trên trình duyệt để chặn web hiệu lực ngay
- Vào **Settings** của Chrome / Edge → tìm **`Use secure DNS`** → chuyển sang **Off** *(hoặc áp dụng khóa Registry `DnsOverHttpsMode = off` ở mục 6 của [agent/README_SERVICE.md](agent/README_SERVICE.md))*.
- **Đóng hẳn rồi mở lại trình duyệt** để xóa DNS cache & kết nối QUIC cũ trước khi thử truy cập trang bị chặn (vd `youtube.com`, `roblox.com`).

**Xử lý nhanh lỗi thường gặp trên máy trẻ:**
- *PowerShell báo `running scripts is disabled` khi chạy `Activate.ps1`:* chạy `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` trước, hoặc gọi thẳng `.\.venv\Scripts\python.exe src\service.py ...`.
- *`tray_ui.py` báo `WinError 10061` (actively refused):* do `service.py` chưa chạy hoặc đã dừng — hãy bật `service.py --console` (hoặc Service) trước rồi mới mở `tray_ui.py`.
- *Bấm "Khóa ngay" trên Dashboard nhưng màn hình Windows không khóa:* ở chế độ `--console` phải đặt `$env:OGK_ENABLE_OS_LOCK = "1"` trước khi chạy; lưu ý khi test xong nhớ bấm **Mở khóa** trên Dashboard (nếu không Agent sẽ tự khóa lại sau 5 giây).
- *Thêm tên miền vào danh sách chặn (vd `youtube.com`) nhưng trình duyệt vẫn vào được:* đảm bảo đã chạy PowerShell **Admin** với `$env:OGK_ENABLE_NETWORK_DNS_GUARD = "1"`, đã tắt *Use secure DNS* (DoH) trên trình duyệt, chạy `ipconfig /flushdns` và đóng mở lại trình duyệt.
- *Lỡ tắt ngang cửa sổ Agent làm DNS kẹt ở `127.0.0.1` (mất mạng):* chạy trong PowerShell Admin: `netsh interface ipv4 set dnsservers name="Wi-Fi" source=dhcp` (thay `"Wi-Fi"` bằng `"Ethernet"` nếu dùng dây mạng).

### 4.3. Chạy kiểm thử tự động (Unit Tests + Integration Scenarios)
```powershell
# Cài đủ phụ thuộc của server + agent để chạy cả test server (nếu thiếu, test server tự skip)
pip install -r server/requirements.txt dnslib psutil
# Cách 1: Dùng pytest (khuyến nghị — chạy đủ 157/157 unit & integration tests trên 19 tệp)
pytest tests/ -v

# Cách 2: unittest có sẵn của Python — CHỈ chạy được các test dạng unittest.TestCase (Dashboard/Tray);
# test Server và Agent viết theo pytest (dùng tmp_path) nên phải chạy bằng Cách 1
python -m unittest discover -s tests -t . -v
```

## 5. Tài liệu bắt buộc
- [Chính sách quyền riêng tư (PRIVACY.md)](docs/PRIVACY.md)
- [Mô hình mối đe dọa (THREATMODEL.md)](docs/THREATMODEL.md)
- [Khai báo sử dụng AI (AI_USAGE.md)](docs/AI_USAGE.md)
- [Hợp đồng kỹ thuật nội bộ nhóm](docs/TECH_CONTRACT.md)
- [Bảng phân công & tiến độ 6 tuần (TODO.md)](docs/TODO.md)
