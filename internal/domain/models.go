package domain

import (
	"encoding/json"
	"time"
)

// MonitorStatus represents the runtime health state of a monitor or derived node state.
type MonitorStatus string

const (
	StatusPending     MonitorStatus = "pending"
	StatusUp          MonitorStatus = "up"
	StatusDegraded    MonitorStatus = "degraded"
	StatusDown        MonitorStatus = "down"
	StatusPaused      MonitorStatus = "paused"
	StatusMaintenance MonitorStatus = "maintenance"
)

// MonitorType enumerates all 22 supported monitoring protocols.
type MonitorType string

const (
	TypeHTTP      MonitorType = "http"
	TypeTLS       MonitorType = "tls"
	TypeTCP       MonitorType = "tcp"
	TypeUDP       MonitorType = "udp"
	TypeICMP      MonitorType = "icmp"
	TypeDNS       MonitorType = "dns"
	TypeWebSocket MonitorType = "websocket"
	TypeGRPC      MonitorType = "grpc"
	TypeMQTT      MonitorType = "mqtt"
	TypeSMTP      MonitorType = "smtp"
	TypeIMAP      MonitorType = "imap"
	TypePOP3      MonitorType = "pop3"
	TypeSSH       MonitorType = "ssh"
	TypeFTP       MonitorType = "ftp"
	TypeRedis     MonitorType = "redis"
	TypePostgres  MonitorType = "postgres"
	TypeMySQL     MonitorType = "mysql"
	TypeMongoDB   MonitorType = "mongodb"
	TypeSNMP      MonitorType = "snmp"
	TypeNTP       MonitorType = "ntp"
	TypeDocker     MonitorType = "docker"
	TypeHeartbeat  MonitorType = "heartbeat"
	TypeClashProxy MonitorType = "clash_proxy"
)

// AllMonitorTypes lists every supported protocol in canonical order.
var AllMonitorTypes = []MonitorType{
	TypeHTTP, TypeTLS, TypeWebSocket,
	TypeTCP, TypeUDP, TypeICMP, TypeDNS, TypeNTP, TypeSNMP,
	TypeGRPC, TypeMQTT, TypeSMTP, TypeIMAP, TypePOP3, TypeSSH, TypeFTP,
	TypeRedis, TypePostgres, TypeMySQL, TypeMongoDB,
	TypeDocker, TypeHeartbeat, TypeClashProxy,
}

func (t MonitorType) Valid() bool {
	for _, m := range AllMonitorTypes {
		if m == t {
			return true
		}
	}
	return false
}

// IncidentState tracks an outage lifecycle.
type IncidentState string

const (
	IncidentOpen         IncidentState = "open"
	IncidentAcknowledged IncidentState = "acknowledged"
	IncidentResolved     IncidentState = "resolved"
)

// AlertEventType enumerates notification trigger events.
type AlertEventType string

const (
	EventDown            AlertEventType = "DOWN"
	EventDegraded        AlertEventType = "DEGRADED"
	EventTLSExpiring     AlertEventType = "TLS_EXPIRING"
	EventRecovered       AlertEventType = "RECOVERED"
	EventEscalated       AlertEventType = "ESCALATED"
	EventRepeat          AlertEventType = "REPEAT"
	EventHeartbeatMissed AlertEventType = "HEARTBEAT_MISSED"
	EventTest            AlertEventType = "TEST"
)

// NotificationStatus tracks delivery state of a notification attempt.
type NotificationStatus string

const (
	NotifyPending    NotificationStatus = "pending"
	NotifySent       NotificationStatus = "sent"
	NotifyFailed     NotificationStatus = "failed"
	NotifySuppressed NotificationStatus = "suppressed"
)

// UserQuota caps resource creation per user (0 means unlimited).
type UserQuota struct {
	MaxGroups      int `json:"max_groups"`
	MaxNodes       int `json:"max_nodes"`
	MaxMonitors    int `json:"max_monitors"`
	MinIntervalSec int `json:"min_interval_sec"`
}

// User represents an internal account provisioned by an administrator.
type User struct {
	ID                 string     `json:"id"`
	Username           string     `json:"username"`
	DisplayName        string     `json:"display_name"`
	Email              string     `json:"email"`
	PasswordHash       string     `json:"-"`
	Role               Role       `json:"role"`
	Permissions        []string   `json:"permissions"`
	Active             bool       `json:"active"`
	MustChangePassword bool       `json:"must_change_password"`
	Timezone           string     `json:"timezone"`
	Quota              UserQuota  `json:"quota"`
	LastLoginAt        *time.Time `json:"last_login_at,omitempty"`
	CreatedBy          string     `json:"created_by,omitempty"`
	CreatedAt          time.Time  `json:"created_at"`
	UpdatedAt          time.Time  `json:"updated_at"`
}

// Session stores a revocable refresh token session (WebUI or iPhone device).
type Session struct {
	ID               string     `json:"id"`
	UserID           string     `json:"user_id"`
	RefreshTokenHash string     `json:"-"`
	DeviceName       string     `json:"device_name"`
	Platform         string     `json:"platform"` // web | ios | api
	ClientVersion    string     `json:"client_version"`
	IP               string     `json:"ip"`
	UserAgent        string     `json:"user_agent"`
	ExpiresAt        time.Time  `json:"expires_at"`
	RevokedAt        *time.Time `json:"revoked_at,omitempty"`
	LastSeenAt       time.Time  `json:"last_seen_at"`
	CreatedAt        time.Time  `json:"created_at"`
}

// APIKey represents a scoped personal access token for scripts, shortcuts, or automation.
type APIKey struct {
	ID         string     `json:"id"`
	UserID     string     `json:"user_id"`
	Name       string     `json:"name"`
	KeyPrefix  string     `json:"key_prefix"`
	KeyHash    string     `json:"-"`
	Scopes     []string   `json:"scopes"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
}

// ResourceGrant grants an internal user an ordered access level to a group, node, or monitor.
type ResourceGrant struct {
	ID           string       `json:"id"`
	SubjectType  string       `json:"subject_type"` // "user"
	SubjectID    string       `json:"subject_id"`
	ResourceType ResourceType `json:"resource_type"`
	ResourceID   string       `json:"resource_id"`
	AccessLevel  AccessLevel  `json:"access_level"`
	GrantedBy    string       `json:"granted_by"`
	ExpiresAt    *time.Time   `json:"expires_at,omitempty"`
	Note         string       `json:"note"`
	CreatedAt    time.Time    `json:"created_at"`
}

// Group organizes nodes and monitors logically.
type Group struct {
	ID          string      `json:"id"`
	OwnerID     string      `json:"owner_id"`
	Name        string      `json:"name"`
	Color       string      `json:"color"`
	Description string      `json:"description"`
	SortOrder   int         `json:"sort_order"`
	Shared      bool        `json:"shared"` // if true, all active users get read-only view
	MyAccess    AccessLevel `json:"my_access,omitempty"`
	CreatedAt   time.Time   `json:"created_at"`
	UpdatedAt   time.Time   `json:"updated_at"`
}

// Node represents a physical server, VPS, host, router, or cluster node.
type Node struct {
	ID            string            `json:"id"`
	OwnerID       string            `json:"owner_id"`
	GroupID       string            `json:"group_id,omitempty"`
	Name          string            `json:"name"`
	Host          string            `json:"host"`
	Region        string            `json:"region"`
	Tags          []string          `json:"tags"`
	Description   string            `json:"description"`
	Metadata      map[string]string `json:"metadata,omitempty"`
	Shared        bool              `json:"shared"`
	DerivedStatus MonitorStatus     `json:"derived_status"`
	MonitorCount  int               `json:"monitor_count,omitempty"`
	UpCount       int               `json:"up_count,omitempty"`
	DegradedCount int               `json:"degraded_count,omitempty"`
	DownCount     int               `json:"down_count,omitempty"`
	MyAccess      AccessLevel       `json:"my_access,omitempty"`
	CreatedAt     time.Time         `json:"created_at"`
	UpdatedAt     time.Time         `json:"updated_at"`
}

// Monitor represents a single protocol check attached to a node or standalone.
type Monitor struct {
	ID                 string          `json:"id"`
	OwnerID            string          `json:"owner_id"`
	NodeID             string          `json:"node_id,omitempty"`
	GroupID            string          `json:"group_id,omitempty"`
	Name               string          `json:"name"`
	Type               MonitorType     `json:"type"`
	Config             json.RawMessage `json:"config"` // protocol-specific config JSON (secrets encrypted at rest in DB)
	IntervalSec        int             `json:"interval_sec"`
	RetryIntervalSec   int             `json:"retry_interval_sec"`
	MaxRetries         int             `json:"max_retries"`
	RecoveryThreshold  int             `json:"recovery_threshold"`
	TimeoutMS          int             `json:"timeout_ms"`
	LatencyWarnMS      int             `json:"latency_warn_ms"`
	TLSWarnDays        int             `json:"tls_warn_days"`
	GracePeriodSec     int             `json:"grace_period_sec"` // used by heartbeat
	Enabled            bool            `json:"enabled"`
	Shared             bool            `json:"shared"`
	Tags               []string        `json:"tags"`
	Description        string          `json:"description"`
	Status             MonitorStatus   `json:"status"`
	ConsecutiveFails   int             `json:"consecutive_fails"`
	ConsecutiveOK      int             `json:"consecutive_ok"`
	LastCheckAt        *time.Time      `json:"last_check_at,omitempty"`
	LastLatencyMS      float64         `json:"last_latency_ms"`
	LastStatusCode     int             `json:"last_status_code,omitempty"`
	LastError          string          `json:"last_error,omitempty"`
	LastTLSWarnSentAt  *time.Time      `json:"last_tls_warn_sent_at,omitempty"`
	TLSExpiresAt       *time.Time      `json:"tls_expires_at,omitempty"`
	TLSDaysLeft        *int            `json:"tls_days_left,omitempty"`
	HeartbeatTokenHash string          `json:"-"`
	HeartbeatMasked    string          `json:"heartbeat_token_masked,omitempty"`
	NextRunAt          *time.Time      `json:"next_run_at,omitempty"`
	MyAccess           AccessLevel     `json:"my_access,omitempty"`
	CreatedAt          time.Time       `json:"created_at"`
	UpdatedAt          time.Time       `json:"updated_at"`
}

// CheckResult stores one execution result of a monitor probe.
type CheckResult struct {
	ID         int64              `json:"id"`
	MonitorID  string             `json:"monitor_id"`
	Status     MonitorStatus      `json:"status"`
	LatencyMS  float64            `json:"latency_ms"`
	StatusCode int                `json:"status_code,omitempty"`
	Timing     map[string]float64 `json:"timing,omitempty"`
	Meta       map[string]any     `json:"meta,omitempty"`
	ErrorMsg   string             `json:"error_msg,omitempty"`
	CheckedAt  time.Time          `json:"checked_at"`
}

// CheckRollup stores pre-aggregated hourly or daily uptime and latency statistics.
type CheckRollup struct {
	MonitorID     string    `json:"monitor_id"`
	BucketType    string    `json:"bucket_type"` // "hour" | "day"
	BucketStart   time.Time `json:"bucket_start"`
	TotalChecks   int       `json:"total_checks"`
	UpCount       int       `json:"up_count"`
	DegradedCount int       `json:"degraded_count"`
	DownCount     int       `json:"down_count"`
	AvgLatencyMS  float64   `json:"avg_latency_ms"`
	P95LatencyMS  float64   `json:"p95_latency_ms"`
	MaxLatencyMS  float64   `json:"max_latency_ms"`
	UptimePercent float64   `json:"uptime_percent"`
}

// Incident tracks a continuous outage or alert episode on a monitor.
type Incident struct {
	ID             string         `json:"id"`
	OwnerID        string         `json:"owner_id"`
	MonitorID      string         `json:"monitor_id"`
	NodeID         string         `json:"node_id,omitempty"`
	MonitorName    string         `json:"monitor_name,omitempty"`
	NodeName       string         `json:"node_name,omitempty"`
	Severity       string         `json:"severity"` // "critical" | "warning"
	State          IncidentState  `json:"state"`
	StartedAt      time.Time      `json:"started_at"`
	AcknowledgedAt *time.Time     `json:"acknowledged_at,omitempty"`
	AcknowledgedBy string         `json:"acknowledged_by,omitempty"`
	ResolvedAt     *time.Time     `json:"resolved_at,omitempty"`
	DurationSec    int64          `json:"duration_sec"`
	Summary        string         `json:"summary"`
	LastError      string         `json:"last_error"`
	BarkMessageID  string         `json:"bark_message_id"`
	RepeatCount    int            `json:"repeat_count"`
	Escalated      bool           `json:"escalated"`
	LastNotifiedAt *time.Time     `json:"last_notified_at,omitempty"`
	CreatedAt      time.Time      `json:"created_at"`
	UpdatedAt      time.Time      `json:"updated_at"`
}

// MaintenanceWindow suppresses alerts during planned work.
type MaintenanceWindow struct {
	ID                    string       `json:"id"`
	OwnerID               string       `json:"owner_id"`
	Name                  string       `json:"name"`
	Description           string       `json:"description"`
	ScopeType             ResourceType `json:"scope_type"` // global | group | node | monitor
	ScopeID               string       `json:"scope_id,omitempty"`
	StartsAt              time.Time    `json:"starts_at"`
	EndsAt                time.Time    `json:"ends_at"`
	CronExpr              string       `json:"cron_expr,omitempty"` // optional recurring start
	DurationMin           int          `json:"duration_min,omitempty"`
	Timezone              string       `json:"timezone"`
	SuppressNotifications bool         `json:"suppress_notifications"`
	Enabled               bool         `json:"enabled"`
	CreatedAt             time.Time    `json:"created_at"`
	UpdatedAt             time.Time    `json:"updated_at"`
}

// BarkDefaults stores default Bark push parameters for a channel.
type BarkDefaults struct {
	Level        string `json:"level,omitempty"` // passive | active | timeSensitive | critical
	Volume       *int   `json:"volume,omitempty"` // 0..10
	Call         *int   `json:"call,omitempty"`   // 0 | 1
	Sound        string `json:"sound,omitempty"`
	SoundURL     string `json:"soundUrl,omitempty"`
	Icon         string `json:"icon,omitempty"`
	Image        string `json:"image,omitempty"`
	Group        string `json:"group,omitempty"`
	BadgeMode    string `json:"badge_mode,omitempty"` // none | fixed | open_incidents
	Badge        *int   `json:"badge,omitempty"`
	URL          string `json:"url,omitempty"`
	Action       string `json:"action,omitempty"` // "" | "none"
	Copy         string `json:"copy,omitempty"`
	AutoCopy     *int   `json:"autoCopy,omitempty"` // 0 | 1
	IsArchive    *int   `json:"isArchive,omitempty"` // 0 | 1
	TTL          *int   `json:"ttl,omitempty"`
	UseMarkdown  bool   `json:"use_markdown,omitempty"`
	RecallOnOk   bool   `json:"recall_on_recovery,omitempty"`
	UpdateSameID bool   `json:"update_same_id,omitempty"`
}

// BarkChannel represents a user's Bark notification endpoint (official or self-hosted).
type BarkChannel struct {
	ID             string            `json:"id"`
	OwnerID        string            `json:"owner_id"`
	Name           string            `json:"name"`
	ServerURL      string            `json:"server_url"`
	DeviceKeys     []string          `json:"-"`
	MaskedKeys     []string          `json:"device_keys_masked"`
	IsSelfHosted   bool              `json:"is_self_hosted"`
	BatchSize      int               `json:"batch_size"`
	AuthHeaders    map[string]string `json:"-"`
	AuthHeaderKeys []string          `json:"auth_header_keys,omitempty"`
	TLSSkipVerify  bool              `json:"tls_skip_verify"`
	EncEnabled     bool              `json:"enc_enabled"`
	EncAlgorithm   string            `json:"enc_algorithm"` // AES-128-CBC, AES-192-CBC, AES-256-CBC, AES-*-ECB, AES-*-GCM
	EncKey         string            `json:"-"`
	EncKeyMasked   string            `json:"enc_key_masked,omitempty"`
	EncIVMode      string            `json:"enc_iv_mode"` // "random" | "fixed"
	EncFixedIV     string            `json:"-"`
	EncFixedIVMask string            `json:"enc_fixed_iv_masked,omitempty"`
	Defaults       BarkDefaults      `json:"defaults"`
	TimeoutMS      int               `json:"timeout_ms"`
	Enabled        bool              `json:"enabled"`
	LastTestAt     *time.Time        `json:"last_test_at,omitempty"`
	LastTestStatus string            `json:"last_test_status,omitempty"`
	LastTestError  string            `json:"last_test_error,omitempty"`
	CreatedAt      time.Time         `json:"created_at"`
	UpdatedAt      time.Time         `json:"updated_at"`
}

// QuietHours defines a daily DND window in the rule's timezone.
type QuietHours struct {
	Enabled             bool   `json:"enabled"`
	Start               string `json:"start"` // "HH:MM"
	End                 string `json:"end"`   // "HH:MM"
	Timezone            string `json:"timezone"`
	AllowCriticalBypass bool   `json:"allow_critical_bypass"`
}

// AlertTemplate defines customizable message templates for Bark notifications.
type AlertTemplate struct {
	Title    string `json:"title,omitempty"`
	Subtitle string `json:"subtitle,omitempty"`
	Body     string `json:"body,omitempty"`
	Markdown string `json:"markdown,omitempty"`
	Group    string `json:"group,omitempty"`
	URL      string `json:"url,omitempty"`
	Copy     string `json:"copy,omitempty"`
}

// AlertRule ties authorized resources and events to Bark channels and anti-fatigue policies.
type AlertRule struct {
	ID               string                         `json:"id"`
	OwnerID          string                         `json:"owner_id"`
	Name             string                         `json:"name"`
	ScopeType        ResourceType                   `json:"scope_type"` // global | group | node | monitor
	ScopeID          string                         `json:"scope_id,omitempty"`
	Events           []AlertEventType               `json:"events"`
	ChannelIDs       []string                       `json:"channel_ids"`
	EventOverrides   map[AlertEventType]BarkDefaults `json:"event_overrides,omitempty"`
	Templates        map[AlertEventType]AlertTemplate `json:"templates,omitempty"`
	CooldownSec      int                            `json:"cooldown_sec"`
	RepeatIntervalSec int                           `json:"repeat_interval_sec"`
	MaxRepeats       int                            `json:"max_repeats"`
	EscalateAfterSec int                            `json:"escalate_after_sec"`
	EscalateParams   *BarkDefaults                  `json:"escalate_params,omitempty"`
	QuietHours       *QuietHours                    `json:"quiet_hours,omitempty"`
	Enabled          bool                           `json:"enabled"`
	CreatedAt        time.Time                      `json:"created_at"`
	UpdatedAt        time.Time                      `json:"updated_at"`
}

// NotificationLog records every notification delivery attempt (and acts as persistent retry queue).
type NotificationLog struct {
	ID             string             `json:"id"`
	OwnerID        string             `json:"owner_id"`
	RuleID         string             `json:"rule_id,omitempty"`
	ChannelID      string             `json:"channel_id"`
	IncidentID     string             `json:"incident_id,omitempty"`
	MonitorID      string             `json:"monitor_id,omitempty"`
	EventType      AlertEventType     `json:"event_type"`
	BarkMessageID  string             `json:"bark_message_id,omitempty"`
	RequestSummary json.RawMessage    `json:"request_summary,omitempty"` // masked payload preview for audit/retry
	Encrypted      bool               `json:"encrypted"`
	Status         NotificationStatus `json:"status"`
	Attempts       int                `json:"attempts"`
	MaxAttempts    int                `json:"max_attempts"`
	NextRetryAt    *time.Time         `json:"next_retry_at,omitempty"`
	HTTPStatus     int                `json:"http_status,omitempty"`
	ResponseBody   string             `json:"response_body,omitempty"`
	ErrorMsg       string             `json:"error_msg,omitempty"`
	CreatedAt      time.Time          `json:"created_at"`
	SentAt         *time.Time         `json:"sent_at,omitempty"`
}

// AuditLog records security-sensitive mutations and authorization changes.
type AuditLog struct {
	ID           int64          `json:"id"`
	UserID       string         `json:"user_id,omitempty"`
	Username     string         `json:"username,omitempty"`
	Action       string         `json:"action"`
	ResourceType string         `json:"resource_type,omitempty"`
	ResourceID   string         `json:"resource_id,omitempty"`
	Meta         map[string]any `json:"meta,omitempty"`
	IP           string         `json:"ip,omitempty"`
	CreatedAt    time.Time      `json:"created_at"`
}

// DeviceRegistration is reserved for future direct iPhone APNs / widget push integration.
type DeviceRegistration struct {
	ID          string    `json:"id"`
	UserID      string    `json:"user_id"`
	Platform    string    `json:"platform"` // ios
	DeviceToken string    `json:"-"`
	MaskedToken string    `json:"device_token_masked"`
	DeviceName  string    `json:"device_name"`
	AppVersion  string    `json:"app_version"`
	UpdatedAt   time.Time `json:"updated_at"`
	CreatedAt   time.Time `json:"created_at"`
}

// SSEEvent represents a real-time event pushed over /api/v1/events/stream.
type SSEEvent struct {
	ID        int64          `json:"id"`
	Type      string         `json:"type"` // monitor.checked | monitor.status_changed | incident.updated | node.updated | notification.sent
	OwnerID   string         `json:"-"`
	GroupID   string         `json:"-"`
	NodeID    string         `json:"-"`
	MonitorID string         `json:"-"`
	Payload   map[string]any `json:"payload"`
	Timestamp time.Time      `json:"timestamp"`
}

// DashboardSummary is a compact status snapshot optimized for WebUI and future iPhone widgets.
type DashboardSummary struct {
	TotalGroups   int       `json:"total_groups"`
	TotalNodes    int       `json:"total_nodes"`
	TotalMonitors int       `json:"total_monitors"`
	Up            int       `json:"up"`
	Degraded      int       `json:"degraded"`
	Down          int       `json:"down"`
	Paused        int       `json:"paused"`
	Maintenance   int       `json:"maintenance"`
	Pending       int       `json:"pending"`
	OpenIncidents int       `json:"open_incidents"`
	Uptime24h     float64   `json:"uptime_24h"`
	TLSExpiring   int       `json:"tls_expiring"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// ClashSubscription stores an imported Clash YAML or Base64/URI proxy subscription.
type ClashSubscription struct {
	ID                 string            `json:"id"`
	OwnerID            string            `json:"owner_id"`
	Name               string            `json:"name"`
	SourceType         string            `json:"source_type"` // "url" | "yaml" | "uri_list"
	URL                string            `json:"-"`
	URLMasked          string            `json:"url_masked,omitempty"`
	Headers            map[string]string `json:"-"`
	HeaderKeys         []string          `json:"header_keys,omitempty"`
	UserAgent          string            `json:"user_agent"`
	SyncIntervalMin    int               `json:"sync_interval_min"` // 0 = manual only
	Enabled            bool              `json:"enabled"`
	TestURL            string            `json:"test_url"`
	SpeedTestURL       string            `json:"speed_test_url"`
	SpeedMaxBytes      int64             `json:"speed_max_bytes"`
	SpeedMaxDurationS  int               `json:"speed_max_duration_sec"`
	UploadBytes        int64             `json:"upload_bytes"`
	DownloadBytes      int64             `json:"download_bytes"`
	TotalBytes         int64             `json:"total_bytes"`
	ExpireAt           *time.Time        `json:"expire_at,omitempty"`
	NodeCount          int               `json:"node_count"`
	AvailableCount     int               `json:"available_count"`
	LastSyncAt         *time.Time        `json:"last_sync_at,omitempty"`
	LastSyncStatus     string            `json:"last_sync_status,omitempty"` // ok | failed
	LastSyncError      string            `json:"last_sync_error,omitempty"`
	CreatedAt          time.Time         `json:"created_at"`
	UpdatedAt          time.Time         `json:"updated_at"`
}

// ClashNode stores one parsed encrypted proxy node belonging to a ClashSubscription.
type ClashNode struct {
	ID             string          `json:"id"`
	OwnerID        string          `json:"owner_id"`
	SubscriptionID string          `json:"subscription_id"`
	StableKey      string          `json:"stable_key"`
	Name           string          `json:"name"`
	Protocol       string          `json:"protocol"` // ss, ssr, vmess, vless, trojan, hysteria, hysteria2, tuic, wireguard, snell, anytls, mieru, http, socks5, ssh, ...
	Server         string          `json:"server"`
	Port           int             `json:"port"`
	UDP            bool            `json:"udp"`
	Config         json.RawMessage `json:"config"` // decrypted internally; API layer redacts sensitive fields!
	Available      *bool           `json:"available,omitempty"`
	LatencyMS      float64         `json:"latency_ms"`
	StatusCode     int             `json:"status_code,omitempty"`
	SpeedMbps      float64         `json:"speed_mbps"`
	SpeedBytes     int64           `json:"speed_bytes"`
	SpeedDurationS float64         `json:"speed_duration_sec"`
	ExitIP         string          `json:"exit_ip,omitempty"`
	LastError      string          `json:"last_error,omitempty"`
	LastTestAt     *time.Time      `json:"last_test_at,omitempty"`
	LastSpeedAt    *time.Time      `json:"last_speed_at,omitempty"`
	MonitorID      string          `json:"monitor_id,omitempty"` // optional linked monitor if imported for continuous alerting
	Removed        bool            `json:"removed"`
	CreatedAt      time.Time       `json:"created_at"`
	UpdatedAt      time.Time       `json:"updated_at"`
}

// ClashNodeTestResult captures one availability, latency, and optional speed test outcome.
type ClashNodeTestResult struct {
	NodeID         string    `json:"node_id,omitempty"`
	Name           string    `json:"name"`
	Protocol       string    `json:"protocol"`
	Server         string    `json:"server"`
	Port           int       `json:"port"`
	Available      bool      `json:"available"`
	LatencyMS      float64   `json:"latency_ms"`
	TTFBMS         float64   `json:"ttfb_ms,omitempty"`
	StatusCode     int       `json:"status_code,omitempty"`
	SpeedMbps      float64   `json:"speed_mbps,omitempty"`
	SpeedMBps      float64   `json:"speed_mbytes_per_sec,omitempty"`
	SpeedBytes     int64     `json:"speed_bytes,omitempty"`
	SpeedDurationS float64   `json:"speed_duration_sec,omitempty"`
	SpeedError     string    `json:"speed_error,omitempty"`
	ExitIP         string    `json:"exit_ip,omitempty"`
	ErrorMsg       string    `json:"error_msg,omitempty"`
	TestedAt       time.Time `json:"tested_at"`
}
