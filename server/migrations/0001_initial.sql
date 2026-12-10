-- Migration 0001: lược đồ khởi tạo OGK-Server (SQLite, chế độ WAL).
-- Sinh tự động từ app/models.py; áp dụng bằng `python -m seed.seed_data` (init_db) hoặc sqlite3 < 0001_initial.sql
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;

CREATE TABLE audit_logs (
	id INTEGER NOT NULL, 
	ts DATETIME NOT NULL, 
	actor_user_id VARCHAR(32), 
	actor_label VARCHAR(80) NOT NULL, 
	ip VARCHAR(64), 
	action VARCHAR(64) NOT NULL, 
	target_type VARCHAR(32), 
	target_id VARCHAR(64), 
	child_id VARCHAR(32), 
	old_value TEXT, 
	new_value TEXT, 
	PRIMARY KEY (id)
);
CREATE INDEX ix_audit_logs_ts ON audit_logs (ts);
CREATE INDEX ix_audit_logs_child_id ON audit_logs (child_id);

CREATE TABLE domain_categories (
	id INTEGER NOT NULL, 
	domain VARCHAR(253) NOT NULL, 
	category VARCHAR(24) NOT NULL, 
	tag VARCHAR(24) NOT NULL, 
	default_action_6_11 VARCHAR(24) NOT NULL, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_domain_categories_domain UNIQUE (domain)
);
CREATE INDEX ix_domain_categories_category ON domain_categories (category);
CREATE INDEX ix_domain_categories_domain ON domain_categories (domain);

CREATE TABLE users (
	id VARCHAR(32) NOT NULL, 
	username VARCHAR(64) NOT NULL, 
	password_hash VARCHAR(256) NOT NULL, 
	role VARCHAR(16) NOT NULL, 
	child_id VARCHAR(32), 
	parent_id VARCHAR(32), 
	failed_login_count INTEGER NOT NULL, 
	locked_until DATETIME, 
	created_at DATETIME NOT NULL, 
	PRIMARY KEY (id), 
	CONSTRAINT ck_users_role CHECK (role IN ('parent', 'child-view', 'admin')), 
	CONSTRAINT fk_users_child_id FOREIGN KEY(child_id) REFERENCES children (id) ON DELETE CASCADE, 
	FOREIGN KEY(parent_id) REFERENCES users (id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX ix_users_username ON users (username);

CREATE TABLE children (
	id VARCHAR(32) NOT NULL, 
	parent_id VARCHAR(32) NOT NULL, 
	display_name_enc TEXT NOT NULL, 
	age_group VARCHAR(8) NOT NULL, 
	created_at DATETIME NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(parent_id) REFERENCES users (id) ON DELETE CASCADE
);
CREATE INDEX ix_children_parent_id ON children (parent_id);

CREATE TABLE web_sessions (
	id INTEGER NOT NULL, 
	token_hash VARCHAR(64) NOT NULL, 
	user_id VARCHAR(32) NOT NULL, 
	csrf_token VARCHAR(64) NOT NULL, 
	ip VARCHAR(64), 
	created_at DATETIME NOT NULL, 
	expires_at DATETIME NOT NULL, 
	revoked_at DATETIME, 
	PRIMARY KEY (id), 
	FOREIGN KEY(user_id) REFERENCES users (id) ON DELETE CASCADE
);
CREATE INDEX ix_web_sessions_user_id ON web_sessions (user_id);
CREATE UNIQUE INDEX ix_web_sessions_token_hash ON web_sessions (token_hash);

CREATE TABLE devices (
	id VARCHAR(32) NOT NULL, 
	child_id VARCHAR(32) NOT NULL, 
	name VARCHAR(80) NOT NULL, 
	fingerprint_hash VARCHAR(64) NOT NULL, 
	enrolled_at DATETIME NOT NULL, 
	consent_user_id VARCHAR(32), 
	consent_ip VARCHAR(64), 
	last_heartbeat_at DATETIME, 
	last_policy_version INTEGER NOT NULL, 
	used_seconds_today INTEGER NOT NULL, 
	is_locked BOOLEAN NOT NULL, 
	clock_skew_sec INTEGER NOT NULL, 
	revoked_at DATETIME, 
	PRIMARY KEY (id), 
	FOREIGN KEY(child_id) REFERENCES children (id) ON DELETE CASCADE
);
CREATE INDEX ix_devices_child_id ON devices (child_id);

CREATE TABLE enroll_codes (
	id INTEGER NOT NULL, 
	code_hash VARCHAR(64) NOT NULL, 
	child_id VARCHAR(32) NOT NULL, 
	created_by VARCHAR(32) NOT NULL, 
	created_ip VARCHAR(64), 
	expires_at DATETIME NOT NULL, 
	used_at DATETIME, 
	PRIMARY KEY (id), 
	FOREIGN KEY(child_id) REFERENCES children (id) ON DELETE CASCADE, 
	FOREIGN KEY(created_by) REFERENCES users (id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX ix_enroll_codes_code_hash ON enroll_codes (code_hash);

CREATE TABLE policies (
	id VARCHAR(32) NOT NULL, 
	child_id VARCHAR(32) NOT NULL, 
	version INTEGER NOT NULL, 
	body_json TEXT NOT NULL, 
	signature_hmac VARCHAR(64) NOT NULL, 
	updated_at DATETIME NOT NULL, 
	updated_by VARCHAR(32), 
	PRIMARY KEY (id), 
	FOREIGN KEY(child_id) REFERENCES children (id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX ix_policies_child_id ON policies (child_id);

CREATE TABLE child_requests (
	id VARCHAR(32) NOT NULL, 
	child_id VARCHAR(32) NOT NULL, 
	device_id VARCHAR(32), 
	kind VARCHAR(16) NOT NULL, 
	requested_minutes INTEGER, 
	subject VARCHAR(253), 
	reason_enc TEXT, 
	status VARCHAR(10) NOT NULL, 
	parent_note_enc TEXT, 
	created_at DATETIME NOT NULL, 
	decided_at DATETIME, 
	decided_by VARCHAR(32), 
	PRIMARY KEY (id), 
	CONSTRAINT ck_req_kind CHECK (kind IN ('extra_time', 'false_positive')), 
	CONSTRAINT ck_req_status CHECK (status IN ('pending', 'approved', 'denied')), 
	FOREIGN KEY(child_id) REFERENCES children (id) ON DELETE CASCADE, 
	FOREIGN KEY(device_id) REFERENCES devices (id) ON DELETE SET NULL
);
CREATE INDEX ix_child_requests_created_at ON child_requests (created_at);
CREATE INDEX ix_child_requests_child_id ON child_requests (child_id);

CREATE TABLE daily_usage (
	id INTEGER NOT NULL, 
	child_id VARCHAR(32) NOT NULL, 
	device_id VARCHAR(32) NOT NULL, 
	day VARCHAR(10) NOT NULL, 
	used_seconds INTEGER NOT NULL, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_daily_usage_device_day UNIQUE (device_id, day), 
	FOREIGN KEY(child_id) REFERENCES children (id) ON DELETE CASCADE, 
	FOREIGN KEY(device_id) REFERENCES devices (id) ON DELETE CASCADE
);
CREATE INDEX ix_daily_usage_child_id ON daily_usage (child_id);

CREATE TABLE device_tokens (
	id INTEGER NOT NULL, 
	device_id VARCHAR(32) NOT NULL, 
	kind VARCHAR(8) NOT NULL, 
	token_hash VARCHAR(64) NOT NULL, 
	expires_at DATETIME NOT NULL, 
	revoked_at DATETIME, 
	PRIMARY KEY (id), 
	CONSTRAINT ck_token_kind CHECK (kind IN ('access','refresh')), 
	FOREIGN KEY(device_id) REFERENCES devices (id) ON DELETE CASCADE
);
CREATE INDEX ix_device_tokens_device_id ON device_tokens (device_id);
CREATE UNIQUE INDEX ix_device_tokens_token_hash ON device_tokens (token_hash);

CREATE TABLE events (
	id INTEGER NOT NULL, 
	idempotency_key VARCHAR(64) NOT NULL, 
	ts DATETIME NOT NULL, 
	device_id VARCHAR(32) NOT NULL, 
	child_id VARCHAR(32) NOT NULL, 
	type VARCHAR(24) NOT NULL, 
	subject VARCHAR(253) NOT NULL, 
	duration_sec INTEGER NOT NULL, 
	policy_id VARCHAR(32) NOT NULL, 
	PRIMARY KEY (id), 
	CONSTRAINT ck_events_type CHECK (type IN ('app_start', 'app_stop', 'domain_query', 'blocked_app', 'blocked_domain', 'quota_warning', 'locked', 'unlock_request', 'override_granted')), 
	UNIQUE (idempotency_key), 
	FOREIGN KEY(device_id) REFERENCES devices (id) ON DELETE CASCADE, 
	FOREIGN KEY(child_id) REFERENCES children (id) ON DELETE CASCADE
);
CREATE INDEX ix_events_ts ON events (ts);
CREATE INDEX ix_events_child_ts ON events (child_id, ts);

CREATE TABLE pending_commands (
	id VARCHAR(32) NOT NULL, 
	device_id VARCHAR(32) NOT NULL, 
	action VARCHAR(20) NOT NULL, 
	created_at DATETIME NOT NULL, 
	created_by VARCHAR(32), 
	delivered_at DATETIME, 
	PRIMARY KEY (id), 
	CONSTRAINT ck_cmd_action CHECK (action IN ('LOCK_NOW', 'UNLOCK_NOW', 'ADD_15_MIN', 'WIPE_LOCAL_DATA')), 
	FOREIGN KEY(device_id) REFERENCES devices (id) ON DELETE CASCADE
);
CREATE INDEX ix_pending_commands_device_id ON pending_commands (device_id);
