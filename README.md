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

## 4. Hướng dẫn cài đặt nhanh trên máy sạch (Mục tiêu <= 15 phút)
### 4.1. Cài đặt và chạy OGK-Server
```powershell
cd server
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
# 1) Khai báo khóa bí mật (không hardcode): sao chép .env.example thành .env, chạy lệnh dưới
#    rồi DÁN 3 dòng in ra thay cho 3 dòng "thay-bang-..." (server từ chối chạy nếu còn giá trị mẫu).
#    Ở chế độ dev, nếu để trống 3 dòng này, server tự sinh khóa và lưu vào server\data\dev_secrets.env.
Copy-Item .env.example .env
python -c "import secrets,base64;print('OGK_HMAC_SECRET='+secrets.token_hex(32));print('OGK_AES_KEY='+base64.urlsafe_b64encode(secrets.token_bytes(32)).decode());print('OGK_DEVICE_PEPPER='+secrets.token_hex(32))"
# 2) Sinh chứng chỉ TLS lab (Root CA + server.crt cho localhost/127.0.0.1) vào agent\certs
python ..\agent\scripts\gen_lab_certs.py
# 3) Tạo CSDL SQLite (WAL) + 234 tên miền phân loại + tài khoản demo + dữ liệu mẫu
python -m seed.seed_data
# 4) Chạy server HTTPS (TLS 1.2+) tại https://localhost:8443
python run_server.py
```
Mở `https://localhost:8443/login` (trình duyệt cần tin cậy `agent\certs\ca.crt`, hoặc bỏ qua cảnh báo khi thử).
Tài liệu API tương tác: `https://localhost:8443/docs`. Khi Agent ghép đôi (`--enroll`), OGK-Server sẽ cấp phát tự động khóa `hmac_secret` qua kênh TLS được ghim chứng chỉ (vẫn có thể ghi đè thủ công bằng `OGK_HMAC_SECRET` nếu muốn).

### 4.2. Cài đặt và chạy OGK-Agent trên Windows
Xem chi tiết tại [agent/README_SERVICE.md](agent/README_SERVICE.md).
```powershell
cd agent
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
# 1) Chạy Agent ở chế độ console (hoặc cài Windows Service bằng `python -m src.service install`):
python -m src.service --console
# 2) Khởi chạy Tray UI và/hoặc Màn hình chính Child App trong phiên người dùng (User Session, không cần Admin):
python src\tray_ui.py
python src\child_app.py
# -> Có thể nhập trực tiếp mã ghép đôi 8 ký tự trên giao diện Child App (hoặc qua CLI: `python -m src.service --enroll <MA_8_KY_TU>`).
# (Hoặc chạy chế độ demo độc lập với Mock IPC khi chưa có Service):
python src\tray_ui.py --demo
python src\child_app.py --demo
```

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
- [Checklist Báo cáo kỹ thuật mạng M1–M6](docs/NETWORK_REPORT_NOTES.md)
