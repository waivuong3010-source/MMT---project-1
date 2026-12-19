-- Migration 0003: Các tính năng mở rộng (F1 thưởng giờ, F2 URL path, F3 nghỉ mắt, F4 tạm nghỉ 2h, F5 TOTP & audit hash chain).

-- F1: Bảng nhiệm vụ thưởng giờ do phụ huynh giao
CREATE TABLE IF NOT EXISTS reward_tasks (
	id VARCHAR(32) NOT NULL,
	child_id VARCHAR(32) NOT NULL,
	title_enc TEXT NOT NULL,
	reward_minutes INTEGER NOT NULL DEFAULT 15,
	status VARCHAR(16) NOT NULL DEFAULT 'assigned',
	created_by VARCHAR(32),
	child_note_enc TEXT,
	parent_note_enc TEXT,
	created_at DATETIME NOT NULL,
	submitted_at DATETIME,
	decided_at DATETIME,
	PRIMARY KEY (id),
	CONSTRAINT ck_reward_status CHECK (status IN ('assigned','submitted','approved','rejected')),
	FOREIGN KEY(child_id) REFERENCES children (id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS ix_reward_tasks_child_id ON reward_tasks (child_id);
CREATE INDEX IF NOT EXISTS ix_reward_tasks_created_at ON reward_tasks (created_at);

-- F5: TOTP 2FA trên bảng users (chạy 1 lần; init_db() cũng tự kiểm tra trước khi ALTER)
ALTER TABLE users ADD COLUMN totp_secret_enc TEXT;
ALTER TABLE users ADD COLUMN totp_enabled BOOLEAN NOT NULL DEFAULT 0;

-- F5: Chuỗi băm chống chỉnh sửa trên bảng audit_logs
ALTER TABLE audit_logs ADD COLUMN prev_hash VARCHAR(64);
ALTER TABLE audit_logs ADD COLUMN entry_hash VARCHAR(64);
CREATE INDEX IF NOT EXISTS ix_audit_logs_entry_hash ON audit_logs (entry_hash);
