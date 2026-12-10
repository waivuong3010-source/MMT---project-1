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

## 3. Tài khoản Demo (Cập nhật khi hoàn thiện seed)
- **Phụ huynh (Parent):** `TODO` / `TODO`
- **Góc nhìn trẻ (Child-view):** `TODO`
- **Quản trị (Admin):** `TODO`

## 4. Hướng dẫn cài đặt nhanh trên máy sạch (Mục tiêu <= 15 phút)
### 4.1. Cài đặt và chạy OGK-Server
```powershell
cd server
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
# TODO: Sinh chứng chỉ TLS lab & cấu hình biến môi trường (.env)
# TODO: Chạy migration & seed dữ liệu mẫu
# python -m seed.seed_data
# uvicorn app.main:app --host 0.0.0.0 --port 8443 --ssl-keyfile ... --ssl-certfile ...
```

### 4.2. Cài đặt và chạy OGK-Agent trên Windows
Xem chi tiết tại [agent/README_SERVICE.md](agent/README_SERVICE.md).
```powershell
cd agent
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
# 1) Cài đặt Windows Service (LocalSystem), cấu hình ACL ProgramData, enroll thiết bị (TV1)
# 2) Khởi chạy Tray UI trong phiên người dùng (User Session, không cần Admin):
python src/tray_ui.py
# (Hoặc chạy chế độ demo độc lập với Mock IPC khi chưa có Service):
python src/tray_ui.py --demo
```

### 4.3. Chạy kiểm thử tự động (19 Unit Tests + 5 Integration Scenarios)
```powershell
# Cách 1: Dùng pytest
pytest tests/ -v

# Cách 2: Dùng unittest tích hợp sẵn của Python (không cần cài thêm gói test)
python -m unittest discover -s tests -t . -v
```

## 5. Tài liệu bắt buộc
- [Chính sách quyền riêng tư (PRIVACY.md)](docs/PRIVACY.md)
- [Mô hình mối đe dọa (THREATMODEL.md)](docs/THREATMODEL.md)
- [Khai báo sử dụng AI (AI_USAGE.md)](docs/AI_USAGE.md)
- [Hợp đồng kỹ thuật nội bộ nhóm](docs/TECH_CONTRACT.md)
- [Bảng phân công & tiến độ 6 tuần (TODO.md)](docs/TODO.md)
- [Checklist Báo cáo kỹ thuật mạng M1–M6](docs/NETWORK_REPORT_NOTES.md)
