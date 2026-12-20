-- Migration 0004: Chống dùng lại mã TOTP (F5 — 2FA).
-- Lưu số chu kỳ 30 giây của mã TOTP đã dùng gần nhất; mã thuộc chu kỳ <= giá trị này bị từ chối.
-- (init_db() cũng tự kiểm tra và bổ sung cột này trên CSDL SQLite cũ.)
ALTER TABLE users ADD COLUMN totp_last_step INTEGER;
