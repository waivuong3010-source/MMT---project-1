# OGK (OpenGuard Kids) — Hệ thống Quản lý Sử dụng Máy tính Trẻ em

> *"Công cụ đồng hành, không phải phần mềm theo dõi lén"*

- **Video giới thiệu & demo sản phẩm (YouTube):** https://youtu.be/SzhEJs56i98
- **Nhóm thực hiện (Đồ án Mạng Máy Tính — Trường ĐH Khoa học Tự nhiên, ĐHQG-HCM):**
  - Vương Thành Phát (`25122034`) — `OGK-Agent` Core, DNS Proxy, App/Screen-time, Network Guard, M1–M6
  - Ngô Hoàng Bảo Thạch (`25122040`) — `OGK-Server`, Bảo mật F5, Cloudflare Tunnel, Dữ liệu phân loại tên miền
  - Nguyễn Xuân Hoàng (`25122021`) — Tray UI, Child Desktop App, Dashboard Responsive, Bộ kiểm thử tự động & Video demo

---

## 1. Cấu trúc mã nguồn & tài liệu nộp kèm
```text
├── agent/          # OGK-Agent trên Windows (Windows Service, DNS Proxy, App Controller, Screen-time, Tray UI & Child App)
├── server/         # OGK-Server (FastAPI, SQLite WAL, WebSocket lệnh khẩn, Seed dữ liệu, Cloudflare Deploy)
├── dashboard/      # Giao diện web Phụ huynh responsive & Màn hình minh bạch cho Trẻ (Jinja2 + Vanilla JS)
├── tests/          # Bộ kiểm thử tự động (163/163 unit & integration tests) + ảnh chụp kết quả
├── docs/           # Báo cáo chính (BaoCao.docx), Báo cáo kỹ thuật mạng (M1–M6), PRIVACY, THREATMODEL, AI_USAGE, bằng chứng đo đạc
└── README.md       # Hướng dẫn triển khai & vận hành sản phẩm
```

## 2. Yêu cầu môi trường
- **Máy của Trẻ (`OGK-Agent`):** Windows 10/11 (x64), Python 3.11+
- **Máy chủ (`OGK-Server`):** Windows / Linux / macOS, Python 3.11+ (FastAPI, Uvicorn, SQLAlchemy, SQLite)

## 3. Tài khoản dùng thử (Lab Demo)
Phụ huynh có thể tự đăng ký tài khoản mới trực tiếp tại trang `/register`, hoặc dùng nhanh các tài khoản mẫu do `python -m seed.seed_data` khởi tạo:

| Vai trò | Tên đăng nhập | Mật khẩu | Ghi chú |
| :--- | :--- | :--- | :--- |
| Phụ huynh (`parent`) | `parent_demo` | `OgkParent@2026` | 2 hồ sơ mẫu: Bé Minh (6–11 tuổi), Bé An (12–15 tuổi) |
| Góc nhìn trẻ (`child-view`) | `child_demo` | `OgkChild@2026!` | Xem dữ liệu sử dụng & nhật ký thay đổi luật của Bé Minh |
| Quản trị (`admin`) | `admin_demo` | `OgkAdmin@2026` | Xem toàn hệ thống và dọn dữ liệu quá hạn 90 ngày |

---

## 4. Hướng dẫn triển khai trên máy mới

### 4.1. Chuẩn bị môi trường (Git & Python)
Nếu máy Windows mới chưa cài **Git** và **Python 3.11+**, cài nhanh qua `winget` trong PowerShell/CMD:
```powershell
winget install --id Git.Git -e --accept-package-agreements --accept-source-agreements
winget install --id Python.Python.3.12 -e --accept-package-agreements --accept-source-agreements
```
Đóng rồi mở lại PowerShell/CMD để nhận biến `PATH`, sau đó tải mã nguồn về máy:
```powershell
git clone https://github.com/waivuong3010-source/MMT---project-1.git
cd MMT---project-1
```

### 4.2. Triển khai OGK-Server

#### Cách A — Triển khai nhanh 1 lệnh & mở công khai qua Cloudflare Tunnel (Khuyến nghị)
Kịch bản [server/scripts/deploy_cloudflare.ps1](server/scripts/deploy_cloudflare.ps1) tự động tạo `server\.venv`, cài thư viện, sinh 3 khóa bí mật thật trong `server\.env`, sinh chứng chỉ TLS lab, seed SQLite WAL, khởi chạy `OGK-Server` và mở link công khai `https://xxxx.trycloudflare.com` kèm sẵn lệnh ghép đôi cho máy trẻ.

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\server\scripts\deploy_cloudflare.ps1
```
- Tùy chọn:
  - Tạo lại CSDL mẫu sạch: `.\server\scripts\deploy_cloudflare.ps1 -ResetDb`
  - Đổi cổng cục bộ: `.\server\scripts\deploy_cloudflare.ps1 -Port 9443`
  - Dùng domain cố định (Cloudflare Zero Trust Named Tunnel): `.\server\scripts\deploy_cloudflare.ps1 -TunnelToken "<TOKEN>"`
- Nhấn `Ctrl+C` để dừng gọn cả Cloudflare Tunnel và `OGK-Server`.
- **Lưu ý TLS:** Khi nối máy trẻ tới link Cloudflare công khai, **không tạo** tệp `agent\certs\ca.crt` tự ký trên máy trẻ.

#### Cách B — Cài đặt và chạy thủ công (Local / mạng LAN)
```powershell
cd server
python -m venv .venv
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# Tạo server\.env và tự sinh 3 khóa bí mật thật (server từ chối chạy nếu còn khóa mẫu)
Copy-Item .env.example .env
python -c "import secrets,base64,pathlib; p=pathlib.Path('.env'); t=p.read_text(encoding='utf-8'); t=t.replace('thay-bang-chuoi-hex-64-ky-tu',secrets.token_hex(32)).replace('thay-bang-base64-32-byte',base64.urlsafe_b64encode(secrets.token_bytes(32)).decode()).replace('thay-bang-chuoi-ngau-nhien',secrets.token_hex(32)); p.write_text(t,encoding='utf-8')"

# Sinh chứng chỉ TLS lab, nạp CSDL mẫu và chạy HTTPS tại https://0.0.0.0:8443
python ..\agent\scripts\gen_lab_certs.py
python -m seed.seed_data
python run_server.py
```
- Dashboard web: `https://localhost:8443/login` (tài liệu API tương tác: `https://localhost:8443/docs`).

---

### 4.3. Triển khai OGK-Agent trên máy của Trẻ (Windows 10/11)
Xem chi tiết kỹ thuật tại [agent/README_SERVICE.md](agent/README_SERVICE.md).

#### Bước 1 — Cài đặt môi trường, phân quyền ACL & ghép đôi
Mở PowerShell **Run as Administrator** tại thư mục `agent\`:
```powershell
cd agent
python -m venv .venv
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
.\scripts\setup_programdata.ps1

# Tạo mã 8 ký tự trên Dashboard Phụ huynh (<URL_SERVER>/login) rồi ghép đôi:
python src\service.py --enroll <MA_8_KY_TU> --server <URL_SERVER>
python src\service.py --status
```

#### Bước 2A — Chế độ chạy thử dành cho phát triển / kiểm thử (`--console`)
- **Cửa sổ 1 (PowerShell Run as Administrator):**
  ```powershell
  $env:OGK_ENABLE_NETWORK_DNS_GUARD = "1"
  $env:OGK_ENABLE_OS_LOCK = "1"
  ipconfig /flushdns
  python src\service.py --console
  ```
  *(Nhấn `Ctrl+C` để dừng gọn và tự hoàn nguyên DNS; đóng cửa sổ terminal sẽ dừng Agent ngay lập tức).*
- **Cửa sổ 2 (PowerShell quyền User thường):**
  ```powershell
  python src\tray_ui.py
  # (Tùy chọn) Mở thêm màn hình chính Child App song song với Tray UI:
  python src\child_app.py --peek
  ```

#### Bước 2B — Chế độ triển khai thực tế trên máy trẻ (Windows Service `LocalSystem`)
Trên máy tính trẻ sử dụng hằng ngày (tài khoản **Standard User**, không có quyền Administrator), chạy các lệnh sau bằng PowerShell **Run as Administrator** tại `agent\`:
```powershell
python src\service.py install
sc.exe failure OGKAgent reset= 86400 actions= restart/5000/restart/5000/restart/5000
python src\service.py start
```
- Cấu hình **Task Scheduler** (sự kiện `At log on`) để tự khởi chạy `python src\tray_ui.py` khi trẻ đăng nhập.
- Ở chế độ dịch vụ, `OGK-Agent` chạy ngầm không có cửa sổ terminal để đóng, tự khởi động cùng Windows, mặc định bật khóa màn hình thật và `NetworkDnsGuard` (khóa DNS `127.0.0.1` + bộ lọc WFP).
- **Khuyến nghị tắt Secure DNS (DoH)** trên trình duyệt Chrome/Edge (`Settings → Privacy and security → Use secure DNS → Off` hoặc khóa Registry mục 6 trong [agent/README_SERVICE.md](agent/README_SERVICE.md)).

---

### 4.4. Chạy bộ kiểm thử tự động
```powershell
pip install -r server/requirements.txt dnslib psutil
pytest tests/ -v
```
Kết quả chuẩn trên bản hoàn thiện: **163/163 PASS** (`147` unit tests + `16` kịch bản tích hợp trên `19` tệp kiểm thử).

---

## 5. Báo cáo & Tài liệu nộp kèm
| Tài liệu | Đường dẫn | Nội dung |
| :--- | :--- | :--- |
| **Video Demo sản phẩm** | https://youtu.be/SzhEJs56i98 | Video giới thiệu & trình diễn toàn bộ hệ thống OGK |
| **Báo cáo chính đồ án** | [docs/BaoCao.docx](docs/BaoCao.docx) | Báo cáo đầy đủ 6 chương (kiến trúc, hiện thực, giao diện, kiểm thử & kết luận) |
| **Báo cáo kỹ thuật mạng (Word)** | [docs/BaoCaoKyThuatMang.docx](docs/BaoCaoKyThuatMang.docx) | Phụ lục kỹ thuật mạng M1–M6 (bản Word hoàn thiện) |
| **Báo cáo kỹ thuật mạng (PDF)** | [docs/BaoCaoKyThuatMang.pdf](docs/BaoCaoKyThuatMang.pdf) | Phụ lục kỹ thuật mạng M1–M6 (bản PDF) |
| **Bằng chứng đo đạc M1–M6** | [docs/evidence/](docs/evidence/) | Tệp bắt gói Wireshark `.pcapng`, ảnh Wireshark & JSON đo hiệu năng/vượt rào |
| **Chính sách quyền riêng tư** | [docs/PRIVACY.md](docs/PRIVACY.md) | Phân tích tuân thủ Luật 91/2025/QH15 & NĐ 356/2025 + văn bản cho học sinh cấp 1 (NT1) |
| **Mô hình mối đe dọa** | [docs/THREATMODEL.md](docs/THREATMODEL.md) | Phân tích STRIDE (10 mối đe dọa) & checklist OWASP ASVS |
| **Khai báo sử dụng AI** | [docs/AI_USAGE.md](docs/AI_USAGE.md) | Nhật ký minh bạch việc sử dụng và kiểm chứng công cụ AI |
| **Hướng dẫn Windows Service** | [agent/README_SERVICE.md](agent/README_SERVICE.md) | Cài đặt `OGKAgent` Service, ACL `ProgramData`, DoH Registry & gỡ cài đặt |
