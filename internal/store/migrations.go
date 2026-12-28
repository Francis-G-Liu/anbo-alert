package store

import (
	"context"
	"fmt"
	"time"
)

type migration struct {
	version int
	name    string
	sql     string
}

var migrations = []migration{
	{
		version: 1,
		name:    "initial_schema",
		sql: `
CREATE TABLE IF NOT EXISTS users (
	id TEXT PRIMARY KEY,
	username TEXT NOT NULL UNIQUE COLLATE NOCASE,
	display_name TEXT NOT NULL DEFAULT '',
	email TEXT NOT NULL DEFAULT '',
	password_hash TEXT NOT NULL,
	role TEXT NOT NULL,
	permissions_json TEXT NOT NULL DEFAULT '[]',
	active INTEGER NOT NULL DEFAULT 1,
	must_change_password INTEGER NOT NULL DEFAULT 0,
	timezone TEXT NOT NULL DEFAULT 'UTC',
	quota_json TEXT NOT NULL DEFAULT '{}',
	last_login_at TEXT,
	created_by TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
	id TEXT PRIMARY KEY,
	user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	refresh_token_hash TEXT NOT NULL UNIQUE,
	device_name TEXT NOT NULL DEFAULT '',
	platform TEXT NOT NULL DEFAULT 'web',
	client_version TEXT NOT NULL DEFAULT '',
	ip TEXT NOT NULL DEFAULT '',
	user_agent TEXT NOT NULL DEFAULT '',
	expires_at TEXT NOT NULL,
	revoked_at TEXT,
	last_seen_at TEXT NOT NULL,
	created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);

CREATE TABLE IF NOT EXISTS api_keys (
	id TEXT PRIMARY KEY,
	user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	name TEXT NOT NULL,
	key_prefix TEXT NOT NULL,
	key_hash TEXT NOT NULL UNIQUE,
	scopes_json TEXT NOT NULL DEFAULT '[]',
	last_used_at TEXT,
	expires_at TEXT,
	revoked_at TEXT,
	created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_api_keys_user ON api_keys(user_id);

CREATE TABLE IF NOT EXISTS groups (
	id TEXT PRIMARY KEY,
	owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
	name TEXT NOT NULL,
	color TEXT NOT NULL DEFAULT '',
	description TEXT NOT NULL DEFAULT '',
	sort_order INTEGER NOT NULL DEFAULT 0,
	shared INTEGER NOT NULL DEFAULT 0,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_groups_owner ON groups(owner_id);
CREATE INDEX IF NOT EXISTS idx_groups_shared ON groups(shared);

CREATE TABLE IF NOT EXISTS nodes (
	id TEXT PRIMARY KEY,
	owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
	group_id TEXT REFERENCES groups(id) ON DELETE SET NULL,
	name TEXT NOT NULL,
	host TEXT NOT NULL DEFAULT '',
	region TEXT NOT NULL DEFAULT '',
	tags_json TEXT NOT NULL DEFAULT '[]',
	description TEXT NOT NULL DEFAULT '',
	metadata_json TEXT NOT NULL DEFAULT '{}',
	shared INTEGER NOT NULL DEFAULT 0,
	derived_status TEXT NOT NULL DEFAULT 'pending',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_nodes_owner ON nodes(owner_id);
CREATE INDEX IF NOT EXISTS idx_nodes_group ON nodes(group_id);
CREATE INDEX IF NOT EXISTS idx_nodes_shared ON nodes(shared);

CREATE TABLE IF NOT EXISTS monitors (
	id TEXT PRIMARY KEY,
	owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
	node_id TEXT REFERENCES nodes(id) ON DELETE SET NULL,
	group_id TEXT REFERENCES groups(id) ON DELETE SET NULL,
	name TEXT NOT NULL,
	type TEXT NOT NULL,
	config_enc TEXT NOT NULL DEFAULT '',
	interval_sec INTEGER NOT NULL DEFAULT 60,
	retry_interval_sec INTEGER NOT NULL DEFAULT 15,
	max_retries INTEGER NOT NULL DEFAULT 2,
	recovery_threshold INTEGER NOT NULL DEFAULT 1,
	timeout_ms INTEGER NOT NULL DEFAULT 10000,
	latency_warn_ms INTEGER NOT NULL DEFAULT 0,
	tls_warn_days INTEGER NOT NULL DEFAULT 14,
	grace_period_sec INTEGER NOT NULL DEFAULT 0,
	enabled INTEGER NOT NULL DEFAULT 1,
	shared INTEGER NOT NULL DEFAULT 0,
	tags_json TEXT NOT NULL DEFAULT '[]',
	description TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL DEFAULT 'pending',
	consecutive_fails INTEGER NOT NULL DEFAULT 0,
	consecutive_ok INTEGER NOT NULL DEFAULT 0,
	last_check_at TEXT,
	last_latency_ms REAL NOT NULL DEFAULT 0,
	last_status_code INTEGER NOT NULL DEFAULT 0,
	last_error TEXT NOT NULL DEFAULT '',
	last_tls_warn_sent_at TEXT,
	tls_expires_at TEXT,
	tls_days_left INTEGER,
	heartbeat_token_hash TEXT UNIQUE,
	heartbeat_token_masked TEXT NOT NULL DEFAULT '',
	next_run_at TEXT,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_monitors_owner ON monitors(owner_id);
CREATE INDEX IF NOT EXISTS idx_monitors_node ON monitors(node_id);
CREATE INDEX IF NOT EXISTS idx_monitors_group ON monitors(group_id);
CREATE INDEX IF NOT EXISTS idx_monitors_enabled_next ON monitors(enabled, next_run_at);
CREATE INDEX IF NOT EXISTS idx_monitors_shared ON monitors(shared);

CREATE TABLE IF NOT EXISTS resource_grants (
	id TEXT PRIMARY KEY,
	subject_type TEXT NOT NULL DEFAULT 'user',
	subject_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	resource_type TEXT NOT NULL,
	resource_id TEXT NOT NULL,
	access_level TEXT NOT NULL,
	granted_by TEXT NOT NULL DEFAULT '',
	expires_at TEXT,
	note TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	UNIQUE(subject_type, subject_id, resource_type, resource_id)
);
CREATE INDEX IF NOT EXISTS idx_resource_grants_subject ON resource_grants(subject_id);
CREATE INDEX IF NOT EXISTS idx_resource_grants_resource ON resource_grants(resource_type, resource_id);
CREATE INDEX IF NOT EXISTS idx_resource_grants_expires ON resource_grants(expires_at);

CREATE TABLE IF NOT EXISTS check_results (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	monitor_id TEXT NOT NULL REFERENCES monitors(id) ON DELETE CASCADE,
	status TEXT NOT NULL,
	latency_ms REAL NOT NULL DEFAULT 0,
	status_code INTEGER NOT NULL DEFAULT 0,
	timing_json TEXT NOT NULL DEFAULT '{}',
	meta_json TEXT NOT NULL DEFAULT '{}',
	error_msg TEXT NOT NULL DEFAULT '',
	checked_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_check_results_monitor_checked ON check_results(monitor_id, checked_at DESC);
CREATE INDEX IF NOT EXISTS idx_check_results_checked ON check_results(checked_at);

CREATE TABLE IF NOT EXISTS check_rollups (
	monitor_id TEXT NOT NULL REFERENCES monitors(id) ON DELETE CASCADE,
	bucket_type TEXT NOT NULL,
	bucket_start TEXT NOT NULL,
	total_checks INTEGER NOT NULL DEFAULT 0,
	up_count INTEGER NOT NULL DEFAULT 0,
	degraded_count INTEGER NOT NULL DEFAULT 0,
	down_count INTEGER NOT NULL DEFAULT 0,
	avg_latency_ms REAL NOT NULL DEFAULT 0,
	p95_latency_ms REAL NOT NULL DEFAULT 0,
	max_latency_ms REAL NOT NULL DEFAULT 0,
	uptime_percent REAL NOT NULL DEFAULT 0,
	PRIMARY KEY (monitor_id, bucket_type, bucket_start)
);
CREATE INDEX IF NOT EXISTS idx_check_rollups_bucket_start ON check_rollups(bucket_type, bucket_start);

CREATE TABLE IF NOT EXISTS incidents (
	id TEXT PRIMARY KEY,
	owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
	monitor_id TEXT NOT NULL REFERENCES monitors(id) ON DELETE CASCADE,
	node_id TEXT,
	severity TEXT NOT NULL DEFAULT 'critical',
	state TEXT NOT NULL DEFAULT 'open',
	started_at TEXT NOT NULL,
	acknowledged_at TEXT,
	acknowledged_by TEXT NOT NULL DEFAULT '',
	resolved_at TEXT,
	duration_sec INTEGER NOT NULL DEFAULT 0,
	summary TEXT NOT NULL DEFAULT '',
	last_error TEXT NOT NULL DEFAULT '',
	bark_message_id TEXT NOT NULL DEFAULT '',
	repeat_count INTEGER NOT NULL DEFAULT 0,
	escalated INTEGER NOT NULL DEFAULT 0,
	last_notified_at TEXT,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_incidents_monitor_state ON incidents(monitor_id, state);
CREATE INDEX IF NOT EXISTS idx_incidents_owner_state ON incidents(owner_id, state);
CREATE INDEX IF NOT EXISTS idx_incidents_started ON incidents(started_at DESC);

CREATE TABLE IF NOT EXISTS maintenance_windows (
	id TEXT PRIMARY KEY,
	owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
	name TEXT NOT NULL,
	description TEXT NOT NULL DEFAULT '',
	scope_type TEXT NOT NULL,
	scope_id TEXT NOT NULL DEFAULT '',
	starts_at TEXT NOT NULL,
	ends_at TEXT NOT NULL,
	cron_expr TEXT NOT NULL DEFAULT '',
	duration_min INTEGER NOT NULL DEFAULT 0,
	timezone TEXT NOT NULL DEFAULT 'UTC',
	suppress_notifications INTEGER NOT NULL DEFAULT 1,
	enabled INTEGER NOT NULL DEFAULT 1,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_maintenance_scope ON maintenance_windows(scope_type, scope_id);
CREATE INDEX IF NOT EXISTS idx_maintenance_window ON maintenance_windows(enabled, starts_at, ends_at);

CREATE TABLE IF NOT EXISTS bark_channels (
	id TEXT PRIMARY KEY,
	owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	name TEXT NOT NULL,
	server_url TEXT NOT NULL,
	device_keys_enc TEXT NOT NULL DEFAULT '',
	device_keys_masked_json TEXT NOT NULL DEFAULT '[]',
	is_self_hosted INTEGER NOT NULL DEFAULT 0,
	batch_size INTEGER NOT NULL DEFAULT 50,
	auth_headers_enc TEXT NOT NULL DEFAULT '',
	auth_header_keys_json TEXT NOT NULL DEFAULT '[]',
	tls_skip_verify INTEGER NOT NULL DEFAULT 0,
	enc_enabled INTEGER NOT NULL DEFAULT 0,
	enc_algorithm TEXT NOT NULL DEFAULT '',
	enc_key_enc TEXT NOT NULL DEFAULT '',
	enc_key_masked TEXT NOT NULL DEFAULT '',
	enc_iv_mode TEXT NOT NULL DEFAULT 'random',
	enc_fixed_iv_enc TEXT NOT NULL DEFAULT '',
	enc_fixed_iv_masked TEXT NOT NULL DEFAULT '',
	defaults_json TEXT NOT NULL DEFAULT '{}',
	timeout_ms INTEGER NOT NULL DEFAULT 10000,
	enabled INTEGER NOT NULL DEFAULT 1,
	last_test_at TEXT,
	last_test_status TEXT NOT NULL DEFAULT '',
	last_test_error TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_bark_channels_owner ON bark_channels(owner_id);

CREATE TABLE IF NOT EXISTS alert_rules (
	id TEXT PRIMARY KEY,
	owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	name TEXT NOT NULL,
	scope_type TEXT NOT NULL,
	scope_id TEXT NOT NULL DEFAULT '',
	events_json TEXT NOT NULL DEFAULT '[]',
	channel_ids_json TEXT NOT NULL DEFAULT '[]',
	event_overrides_json TEXT NOT NULL DEFAULT '{}',
	templates_json TEXT NOT NULL DEFAULT '{}',
	cooldown_sec INTEGER NOT NULL DEFAULT 0,
	repeat_interval_sec INTEGER NOT NULL DEFAULT 0,
	max_repeats INTEGER NOT NULL DEFAULT 0,
	escalate_after_sec INTEGER NOT NULL DEFAULT 0,
	escalate_params_json TEXT,
	quiet_hours_json TEXT,
	enabled INTEGER NOT NULL DEFAULT 1,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alert_rules_owner ON alert_rules(owner_id);
CREATE INDEX IF NOT EXISTS idx_alert_rules_scope ON alert_rules(scope_type, scope_id);

CREATE TABLE IF NOT EXISTS notification_logs (
	id TEXT PRIMARY KEY,
	owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	rule_id TEXT NOT NULL DEFAULT '',
	channel_id TEXT NOT NULL,
	incident_id TEXT NOT NULL DEFAULT '',
	monitor_id TEXT NOT NULL DEFAULT '',
	event_type TEXT NOT NULL,
	bark_message_id TEXT NOT NULL DEFAULT '',
	request_summary_json TEXT NOT NULL DEFAULT '{}',
	encrypted INTEGER NOT NULL DEFAULT 0,
	status TEXT NOT NULL,
	attempts INTEGER NOT NULL DEFAULT 0,
	max_attempts INTEGER NOT NULL DEFAULT 5,
	next_retry_at TEXT,
	http_status INTEGER NOT NULL DEFAULT 0,
	response_body TEXT NOT NULL DEFAULT '',
	error_msg TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	sent_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_notification_logs_status_retry ON notification_logs(status, next_retry_at);
CREATE INDEX IF NOT EXISTS idx_notification_logs_owner_created ON notification_logs(owner_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_notification_logs_incident ON notification_logs(incident_id);

CREATE TABLE IF NOT EXISTS settings (
	key TEXT PRIMARY KEY,
	value TEXT NOT NULL,
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	user_id TEXT NOT NULL DEFAULT '',
	username TEXT NOT NULL DEFAULT '',
	action TEXT NOT NULL,
	resource_type TEXT NOT NULL DEFAULT '',
	resource_id TEXT NOT NULL DEFAULT '',
	meta_json TEXT NOT NULL DEFAULT '{}',
	ip TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_logs_created ON audit_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_user ON audit_logs(user_id);
CREATE INDEX IF NOT EXISTS idx_audit_logs_action ON audit_logs(action);

CREATE TABLE IF NOT EXISTS device_registrations (
	id TEXT PRIMARY KEY,
	user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	platform TEXT NOT NULL DEFAULT 'ios',
	device_token_enc TEXT NOT NULL,
	device_token_hash TEXT NOT NULL,
	device_token_masked TEXT NOT NULL,
	device_name TEXT NOT NULL DEFAULT '',
	app_version TEXT NOT NULL DEFAULT '',
	updated_at TEXT NOT NULL,
	created_at TEXT NOT NULL,
	UNIQUE(user_id, device_token_hash)
);
CREATE INDEX IF NOT EXISTS idx_device_registrations_user ON device_registrations(user_id);
`,
	},
	{
		version: 2,
		name:    "clash_subscriptions_and_nodes",
		sql: `
CREATE TABLE IF NOT EXISTS clash_subscriptions (
	id TEXT PRIMARY KEY,
	owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	name TEXT NOT NULL,
	source_type TEXT NOT NULL DEFAULT 'url',
	url_enc TEXT NOT NULL DEFAULT '',
	url_masked TEXT NOT NULL DEFAULT '',
	headers_enc TEXT NOT NULL DEFAULT '',
	header_keys_json TEXT NOT NULL DEFAULT '[]',
	user_agent TEXT NOT NULL DEFAULT 'clash.meta/1.19',
	sync_interval_min INTEGER NOT NULL DEFAULT 0,
	enabled INTEGER NOT NULL DEFAULT 1,
	test_url TEXT NOT NULL DEFAULT 'https://www.gstatic.com/generate_204',
	speed_test_url TEXT NOT NULL DEFAULT 'https://speed.cloudflare.com/__down?bytes=10000000',
	speed_max_bytes INTEGER NOT NULL DEFAULT 10485760,
	speed_max_duration_sec INTEGER NOT NULL DEFAULT 10,
	upload_bytes INTEGER NOT NULL DEFAULT 0,
	download_bytes INTEGER NOT NULL DEFAULT 0,
	total_bytes INTEGER NOT NULL DEFAULT 0,
	expire_at TEXT,
	last_sync_at TEXT,
	last_sync_status TEXT NOT NULL DEFAULT '',
	last_sync_error TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_clash_subs_owner ON clash_subscriptions(owner_id);

CREATE TABLE IF NOT EXISTS clash_nodes (
	id TEXT PRIMARY KEY,
	owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	subscription_id TEXT NOT NULL REFERENCES clash_subscriptions(id) ON DELETE CASCADE,
	stable_key TEXT NOT NULL,
	name TEXT NOT NULL,
	protocol TEXT NOT NULL,
	server TEXT NOT NULL,
	port INTEGER NOT NULL,
	udp INTEGER NOT NULL DEFAULT 0,
	config_enc TEXT NOT NULL,
	available INTEGER,
	latency_ms REAL NOT NULL DEFAULT 0,
	status_code INTEGER NOT NULL DEFAULT 0,
	speed_mbps REAL NOT NULL DEFAULT 0,
	speed_bytes INTEGER NOT NULL DEFAULT 0,
	speed_duration_sec REAL NOT NULL DEFAULT 0,
	exit_ip TEXT NOT NULL DEFAULT '',
	last_error TEXT NOT NULL DEFAULT '',
	last_test_at TEXT,
	last_speed_at TEXT,
	monitor_id TEXT REFERENCES monitors(id) ON DELETE SET NULL,
	removed INTEGER NOT NULL DEFAULT 0,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	UNIQUE(subscription_id, stable_key)
);
CREATE INDEX IF NOT EXISTS idx_clash_nodes_sub ON clash_nodes(subscription_id);
CREATE INDEX IF NOT EXISTS idx_clash_nodes_owner ON clash_nodes(owner_id);
CREATE INDEX IF NOT EXISTS idx_clash_nodes_proto ON clash_nodes(protocol);
`,
	},
}

func (s *Store) migrate(ctx context.Context) error {
	const createMigrationsTable = `
CREATE TABLE IF NOT EXISTS schema_migrations (
	version INTEGER PRIMARY KEY,
	name TEXT NOT NULL,
	applied_at TEXT NOT NULL
);`
	if _, err := s.db.ExecContext(ctx, createMigrationsTable); err != nil {
		return fmt.Errorf("create schema_migrations table: %w", err)
	}

	applied := make(map[int]bool)
	rows, err := s.db.QueryContext(ctx, "SELECT version FROM schema_migrations")
	if err != nil {
		return fmt.Errorf("query applied migrations: %w", err)
	}
	for rows.Next() {
		var v int
		if err := rows.Scan(&v); err != nil {
			_ = rows.Close()
			return fmt.Errorf("scan migration version: %w", err)
		}
		applied[v] = true
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("iterate migrations: %w", err)
	}
	_ = rows.Close()

	for _, m := range migrations {
		if applied[m.version] {
			continue
		}
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("begin migration %d: %w", m.version, err)
		}
		if _, err := tx.ExecContext(ctx, m.sql); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("apply migration %d (%s): %w", m.version, m.name, err)
		}
		if _, err := tx.ExecContext(
			ctx,
			"INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)",
			m.version, m.name, formatTime(time.Now()),
		); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("record migration %d: %w", m.version, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit migration %d: %w", m.version, err)
		}
	}
	return nil
}
