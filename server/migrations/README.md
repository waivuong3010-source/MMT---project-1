# Database Migrations

OGK-Server dùng SQLite ở chế độ **WAL** (`PRAGMA journal_mode=WAL`, `foreign_keys=ON`, `busy_timeout=5000`
— cấu hình trong `app/database.py`).

| Phiên bản | Tệp | Nội dung |
| :--- | :--- | :--- |
| 0001 | `0001_initial.sql` | 13 bảng: `users`, `children`, `devices`, `enroll_codes`, `device_tokens`, `policies`, `events` (7 trường F3 + `idempotency_key`), `daily_usage`, `child_requests`, `pending_commands`, `audit_logs`, `web_sessions`, `domain_categories` |
| 0002 | `0002_app_group_usage.sql` | Thêm bảng `daily_app_group_usage` lưu bộ đếm độc lập theo nhóm ứng dụng (F1 NÊN CÓ) |
| 0003 | `0003_bonus_features.sql` | Bảng `reward_tasks` (thưởng giờ), cột TOTP trên `users`, chuỗi băm `prev_hash`/`entry_hash` trên `audit_logs` |
| 0004 | `0004_totp_replay_guard.sql` | Thêm cột `users.totp_last_step` để mỗi mã TOTP chỉ dùng được 1 lần (chống phát lại, F5); `init_db()` cũng tự động bổ sung `users.totp_pending_secret_enc` và bảng `system_meta` (điểm neo HMAC chuỗi kiểm toán) |

## Cách áp dụng
```powershell
cd server
python -m seed.seed_data          # gọi init_db() = create_all() từ app/models.py (cùng lược đồ với 0001) + nạp dữ liệu mẫu
python -m seed.seed_data --reset  # xóa CSDL lab rồi tạo lại
```
`0001_initial.sql` được sinh tự động từ `app/models.py` để giảng viên/nhóm đọc lược đồ và đối chiếu
`docs/PRIVACY.md`. Khi đổi lược đồ: thêm tệp `0002_<mo_ta>.sql` chứa câu lệnh `ALTER TABLE` tương ứng.
