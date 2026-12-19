-- Migration 0002: bảng lưu bộ đếm thời lượng độc lập theo nhóm ứng dụng (F1 NÊN CÓ).
CREATE TABLE IF NOT EXISTS daily_app_group_usage (
	id INTEGER NOT NULL,
	child_id VARCHAR(32) NOT NULL,
	device_id VARCHAR(32) NOT NULL,
	day VARCHAR(10) NOT NULL,
	group_id VARCHAR(32) NOT NULL,
	used_seconds INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (id),
	CONSTRAINT uq_daily_group_usage_device_day_group UNIQUE (device_id, day, group_id),
	FOREIGN KEY(child_id) REFERENCES children (id) ON DELETE CASCADE,
	FOREIGN KEY(device_id) REFERENCES devices (id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS ix_daily_app_group_usage_child_id ON daily_app_group_usage (child_id);
