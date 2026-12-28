package config

import (
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config holds all server runtime configuration loaded from environment variables.
type Config struct {
	AppName    string
	AppVersion string
	Env        string // "development" | "production"

	ListenAddr    string
	PublicBaseURL string
	BasePath      string // optional URL path prefix (e.g. "/anbo" for Tailscale Serve --set-path /anbo)
	StaticDir     string // optional built WebUI dist directory served as SPA fallback

	DBPath          string
	DataDir         string
	MasterKeyBase64 string // 32-byte key in base64 or hex, or raw >= 32 chars (derived via SHA-256)
	MasterKeyFile   string

	// Auth & Sessions
	JWTSecret       string
	AccessTokenTTL  time.Duration
	RefreshTokenTTL time.Duration
	CookieSecure    string // "auto" | "true" | "false"
	CookieName      string

	// Initial bootstrap admin (only used when users table is empty)
	BootstrapAdminUsername string
	BootstrapAdminEmail    string
	BootstrapAdminPassword string

	// Tailscale / Reverse Proxy / CORS
	TrustProxyCIDRs    []netip.Prefix
	CORSAllowedOrigins []string

	// Scheduler & Probe settings
	MaxConcurrentProbes int
	DefaultTimeout      time.Duration
	EnableDockerProbe   bool
	BlockMetadataIPs    bool // default true: blocks 169.254.169.254 cloud metadata
	AllowPrivateIPs     bool // default true for internal LAN / Tailscale monitoring
	MinIntervalSec      int

	// Data Retention
	RawRetentionDays       int
	HourlyRollupDays       int
	DailyRollupDays        int
	CleanupIntervalMinutes int
	DefaultTimezone        string

	// Rate Limiting
	AuthRatePerMin      int
	HeartbeatRatePerMin int
	TestPushRatePerMin  int

	// Notification Dispatcher
	NotifyWorkers    int
	NotifyMaxRetries int
}

// Load reads environment variables into a validated Config struct.
func Load() (*Config, error) {
	dataDir := getEnv("ANBO_DATA_DIR", "./data")
	dbPath := getEnv("ANBO_DB_PATH", dataDir+"/anbo.db")

	trustCIDRsRaw := getEnv(
		"ANBO_TRUST_PROXY_CIDRS",
		"127.0.0.1/32,::1/128,100.64.0.0/10,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16",
	)
	trustPrefixes, err := parseCIDRs(trustCIDRsRaw)
	if err != nil {
		return nil, fmt.Errorf("invalid ANBO_TRUST_PROXY_CIDRS: %w", err)
	}

	cfg := &Config{
		AppName:                getEnv("ANBO_APP_NAME", "Anbo Alert"),
		AppVersion:             getEnv("ANBO_APP_VERSION", "1.0.0"),
		Env:                    getEnv("ANBO_ENV", "production"),
		ListenAddr:             getEnv("ANBO_LISTEN_ADDR", ":8080"),
		PublicBaseURL:          strings.TrimRight(getEnv("ANBO_PUBLIC_BASE_URL", "http://localhost:8080"), "/"),
		BasePath:               normalizeBasePath(getEnv("ANBO_BASE_PATH", "")),
		StaticDir:              getEnv("ANBO_STATIC_DIR", ""),
		DataDir:                dataDir,
		DBPath:                 dbPath,
		MasterKeyBase64:        os.Getenv("ANBO_MASTER_KEY"),
		MasterKeyFile:          getEnv("ANBO_MASTER_KEY_FILE", dataDir+"/.master.key"),
		JWTSecret:              os.Getenv("ANBO_JWT_SECRET"),
		AccessTokenTTL:         getDuration("ANBO_ACCESS_TOKEN_TTL", 15*time.Minute),
		RefreshTokenTTL:        getDuration("ANBO_REFRESH_TOKEN_TTL", 30*24*time.Hour),
		CookieSecure:           strings.ToLower(getEnv("ANBO_COOKIE_SECURE", "auto")),
		CookieName:             getEnv("ANBO_COOKIE_NAME", "anbo_refresh"),
		BootstrapAdminUsername: getEnv("ANBO_ADMIN_USERNAME", "admin"),
		BootstrapAdminEmail:    getEnv("ANBO_ADMIN_EMAIL", "admin@local"),
		BootstrapAdminPassword: os.Getenv("ANBO_ADMIN_PASSWORD"),
		TrustProxyCIDRs:        trustPrefixes,
		CORSAllowedOrigins:     parseCSV(getEnv("ANBO_CORS_ALLOWED_ORIGINS", "")),
		MaxConcurrentProbes:    getInt("ANBO_MAX_CONCURRENT_PROBES", 64),
		DefaultTimeout:         getDuration("ANBO_DEFAULT_PROBE_TIMEOUT", 10*time.Second),
		EnableDockerProbe:      getBool("ANBO_ENABLE_DOCKER_PROBE", false),
		BlockMetadataIPs:       getBool("ANBO_BLOCK_METADATA_IPS", true),
		AllowPrivateIPs:        getBool("ANBO_ALLOW_PRIVATE_IPS", true),
		MinIntervalSec:         getInt("ANBO_MIN_INTERVAL_SEC", 10),
		RawRetentionDays:       getInt("ANBO_RAW_RETENTION_DAYS", 30),
		HourlyRollupDays:       getInt("ANBO_HOURLY_ROLLUP_DAYS", 90),
		DailyRollupDays:        getInt("ANBO_DAILY_ROLLUP_DAYS", 365),
		CleanupIntervalMinutes: getInt("ANBO_CLEANUP_INTERVAL_MIN", 30),
		DefaultTimezone:        getEnv("TZ", "Asia/Shanghai"),
		AuthRatePerMin:         getInt("ANBO_AUTH_RATE_PER_MIN", 20),
		HeartbeatRatePerMin:    getInt("ANBO_HEARTBEAT_RATE_PER_MIN", 120),
		TestPushRatePerMin:     getInt("ANBO_TEST_PUSH_RATE_PER_MIN", 15),
		NotifyWorkers:          getInt("ANBO_NOTIFY_WORKERS", 4),
		NotifyMaxRetries:       getInt("ANBO_NOTIFY_MAX_RETRIES", 5),
	}

	switch cfg.CookieSecure {
	case "auto", "true", "false":
	default:
		return nil, fmt.Errorf("invalid ANBO_COOKIE_SECURE %q (must be auto, true, or false)", cfg.CookieSecure)
	}
	if cfg.MaxConcurrentProbes < 1 {
		cfg.MaxConcurrentProbes = 1
	}
	if cfg.MinIntervalSec < 5 {
		cfg.MinIntervalSec = 5
	}
	if cfg.NotifyWorkers < 1 {
		cfg.NotifyWorkers = 1
	}
	if cfg.NotifyMaxRetries < 0 {
		cfg.NotifyMaxRetries = 0
	}
	return cfg, nil
}

func getEnv(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func getInt(key string, fallback int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return fallback
	}
	return n
}

func getBool(key string, fallback bool) bool {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return fallback
	}
	return b
}

func getDuration(key string, fallback time.Duration) time.Duration {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return fallback
	}
	return d
}

func normalizeBasePath(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || s == "/" {
		return ""
	}
	if !strings.HasPrefix(s, "/") {
		s = "/" + s
	}
	return strings.TrimRight(s, "/")
}

func parseCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if s := strings.TrimSpace(p); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func parseCIDRs(raw string) ([]netip.Prefix, error) {
	items := parseCSV(raw)
	out := make([]netip.Prefix, 0, len(items))
	for _, item := range items {
		p, err := netip.ParsePrefix(item)
		if err != nil {
			return nil, fmt.Errorf("%q: %w", item, err)
		}
		out = append(out, p)
	}
	return out, nil
}
