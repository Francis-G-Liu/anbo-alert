package probe

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	"anbo-alert/internal/domain"

	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5"
	"github.com/redis/go-redis/v9"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"go.mongodb.org/mongo-driver/v2/mongo/readpref"
)

// certCapture records leaf certificate expiration from VerifyPeerCertificate callbacks
// when database drivers own the underlying TLS connection.
type certCapture struct {
	mu       sync.Mutex
	leaf     *x509.Certificate
	captured bool
}

func (c *certCapture) wrap(base *tls.Config) *tls.Config {
	prev := base.VerifyPeerCertificate
	base.VerifyPeerCertificate = func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
		if len(rawCerts) > 0 {
			if cert, err := x509.ParseCertificate(rawCerts[0]); err == nil {
				c.mu.Lock()
				c.leaf = cert
				c.captured = true
				c.mu.Unlock()
			}
		}
		if prev != nil {
			return prev(rawCerts, verifiedChains)
		}
		return nil
	}
	return base
}

func (c *certCapture) apply(res *Result, warnDays int) bool {
	c.mu.Lock()
	leaf := c.leaf
	ok := c.captured
	c.mu.Unlock()
	if !ok || leaf == nil {
		return false
	}
	exp := leaf.NotAfter.UTC()
	days := int(math.Floor(time.Until(exp).Hours() / 24))
	res.TLSExpiresAt = &exp
	res.TLSDaysLeft = &days
	if res.Meta == nil {
		res.Meta = map[string]any{}
	}
	res.Meta["cert_subject"] = leaf.Subject.CommonName
	res.Meta["cert_issuer"] = leaf.Issuer.CommonName
	res.Meta["cert_not_after"] = exp.Format(time.RFC3339)
	res.Meta["cert_days_left"] = days
	res.Meta["cert_sans"] = leaf.DNSNames
	return warnDays > 0 && days <= warnDays
}

func formatScalarValue(v any) string {
	switch val := v.(type) {
	case nil:
		return ""
	case []byte:
		return string(val)
	case string:
		return val
	default:
		return fmt.Sprint(val)
	}
}

func splitAddrHost(addr string) string {
	addr = strings.TrimSpace(addr)
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return strings.Trim(h, "[]")
	}
	return strings.Trim(addr, "[]")
}

// --- Redis ---

// RedisConfig configures a Redis PING / optional INFO server check.
type RedisConfig struct {
	Host                 string `json:"host"`
	Port                 int    `json:"port,omitempty"`
	Username             string `json:"username,omitempty"`
	Password             string `json:"password,omitempty"`
	DB                   int    `json:"db,omitempty"`
	TLS                  bool   `json:"tls,omitempty"`
	TLSSkipVerify        bool   `json:"tls_skip_verify,omitempty"`
	ServerName           string `json:"server_name,omitempty"`
	ExpectedInfoContains string `json:"expected_info_contains,omitempty"`
	TLSWarnDays          int    `json:"tls_warn_days,omitempty"`
}

type redisProber struct{}

func (p *redisProber) Type() domain.MonitorType { return domain.TypeRedis }

func (p *redisProber) ValidateConfig(raw json.RawMessage) error {
	var cfg RedisConfig
	if err := UnmarshalConfig(raw, &cfg); err != nil {
		return err
	}
	if strings.TrimSpace(cfg.Host) == "" {
		return errors.New("host is required")
	}
	if cfg.Port < 0 || cfg.Port > 65535 {
		return errors.New("port must be between 1 and 65535")
	}
	if cfg.DB < 0 {
		return errors.New("db cannot be negative")
	}
	if cfg.TLSWarnDays < 0 {
		return errors.New("tls_warn_days cannot be negative")
	}
	return nil
}

func (p *redisProber) Probe(ctx context.Context, raw json.RawMessage, timeout time.Duration, opts Options) Result {
	var cfg RedisConfig
	if err := UnmarshalConfig(raw, &cfg); err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}
	if err := p.ValidateConfig(raw); err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}

	host := strings.Trim(strings.TrimSpace(cfg.Host), "[]")
	port := cfg.Port
	if port == 0 {
		port = 6379
	}
	addr := FormatHostPort(host, port)

	timeout = EffectiveTimeout(timeout, opts.DefaultTimeout)
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if err := ValidateTargetHost(probeCtx, host, opts); err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}

	var mu sync.Mutex
	var tlsState *tls.ConnectionState

	client := redis.NewClient(&redis.Options{
		Addr:                  addr,
		Username:              cfg.Username,
		Password:              cfg.Password,
		DB:                    cfg.DB,
		Protocol:              2, // RESP2 maximizes compatibility across Redis versions and forks
		DialTimeout:           timeout,
		ReadTimeout:           timeout,
		WriteTimeout:          timeout,
		ContextTimeoutEnabled: true,
		MaxRetries:            -1, // fail fast inside monitor timeout
		PoolSize:              1,
		Dialer: func(dialCtx context.Context, network, target string) (net.Conn, error) {
			rawConn, err := (&net.Dialer{}).DialContext(dialCtx, network, target)
			if err != nil {
				return nil, err
			}
			if !cfg.TLS {
				return rawConn, nil
			}
			tlsConn, st, _, tlsErr := upgradeConnTLS(dialCtx, rawConn, host, cfg.ServerName, cfg.TLSSkipVerify)
			if tlsErr != nil {
				_ = rawConn.Close()
				return nil, tlsErr
			}
			mu.Lock()
			tlsState = st
			mu.Unlock()
			return tlsConn, nil
		},
	})
	defer client.Close()

	start := time.Now()
	pong, err := client.Ping(probeCtx).Result()
	latency := time.Since(start)

	meta := map[string]any{
		"host": host,
		"port": port,
		"db":   cfg.DB,
		"tls":  cfg.TLS,
	}
	res := Result{
		LatencyMS: RoundMS(latency),
		Meta:      meta,
	}
	mu.Lock()
	st := tlsState
	mu.Unlock()
	tlsWarn := applyTLSExpiry(&res, st, cfg.TLSWarnDays)

	if err != nil {
		res.ErrorMsg = TruncateString(fmt.Sprintf("redis PING failed: %v", err), 512)
		return res
	}
	meta["ping"] = pong
	if !strings.EqualFold(strings.TrimSpace(pong), "PONG") {
		res.ErrorMsg = fmt.Sprintf("redis PING returned %q (expected PONG)", pong)
		return res
	}

	// Fetch INFO server for version metadata and optional assertion.
	info, infoErr := client.Info(probeCtx, "server").Result()
	if infoErr == nil {
		for _, line := range strings.Split(info, "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "redis_version:") {
				meta["redis_version"] = strings.TrimPrefix(line, "redis_version:")
			} else if strings.HasPrefix(line, "role:") {
				meta["role"] = strings.TrimPrefix(line, "role:")
			}
		}
		if cfg.ExpectedInfoContains != "" && !strings.Contains(info, cfg.ExpectedInfoContains) {
			res.LatencyMS = RoundMS(time.Since(start))
			res.ErrorMsg = fmt.Sprintf("redis INFO server did not contain %q", cfg.ExpectedInfoContains)
			return res
		}
	} else if cfg.ExpectedInfoContains != "" {
		res.LatencyMS = RoundMS(time.Since(start))
		res.ErrorMsg = TruncateString(fmt.Sprintf("redis INFO server failed: %v", infoErr), 512)
		return res
	}

	res.OK = true
	res.LatencyMS = RoundMS(time.Since(start))
	if tlsWarn {
		res.Degraded = true
		res.ErrorMsg = fmt.Sprintf("tls certificate expires in %d days", *res.TLSDaysLeft)
	}
	return res
}

// --- PostgreSQL ---

// PostgresConfig configures a PostgreSQL connectivity and optional read-only scalar check.
type PostgresConfig struct {
	DSN           string `json:"dsn,omitempty"`
	Host          string `json:"host,omitempty"`
	Port          int    `json:"port,omitempty"`
	User          string `json:"user,omitempty"`
	Password      string `json:"password,omitempty"`
	Database      string `json:"database,omitempty"`
	SSLMode       string `json:"sslmode,omitempty"`
	Query         string `json:"query,omitempty"`
	ExpectedValue string `json:"expected_value,omitempty"`
	TLSWarnDays   int    `json:"tls_warn_days,omitempty"`
}

type postgresProber struct{}

func (p *postgresProber) Type() domain.MonitorType { return domain.TypePostgres }

func buildPostgresConnConfig(cfg PostgresConfig) (*pgx.ConnConfig, error) {
	if dsn := strings.TrimSpace(cfg.DSN); dsn != "" {
		return pgx.ParseConfig(dsn)
	}
	host := strings.Trim(strings.TrimSpace(cfg.Host), "[]")
	if host == "" {
		return nil, errors.New("dsn or host is required")
	}
	if cfg.Port < 0 || cfg.Port > 65535 {
		return nil, errors.New("port must be between 1 and 65535")
	}
	port := cfg.Port
	if port == 0 {
		port = 5432
	}
	sslmode := strings.ToLower(strings.TrimSpace(cfg.SSLMode))
	if sslmode == "" {
		sslmode = "disable"
	}
	switch sslmode {
	case "disable", "allow", "prefer", "require", "verify-ca", "verify-full":
	default:
		return nil, fmt.Errorf("invalid sslmode %q", cfg.SSLMode)
	}

	u := &url.URL{
		Scheme: "postgres",
		Host:   FormatHostPort(host, port),
		Path:   "/" + cfg.Database,
	}
	if cfg.User != "" {
		if cfg.Password != "" {
			u.User = url.UserPassword(cfg.User, cfg.Password)
		} else {
			u.User = url.User(cfg.User)
		}
	}
	q := u.Query()
	q.Set("sslmode", sslmode)
	u.RawQuery = q.Encode()
	return pgx.ParseConfig(u.String())
}

func (p *postgresProber) ValidateConfig(raw json.RawMessage) error {
	var cfg PostgresConfig
	if err := UnmarshalConfig(raw, &cfg); err != nil {
		return err
	}
	if _, err := buildPostgresConnConfig(cfg); err != nil {
		return err
	}
	if cfg.ExpectedValue != "" && strings.TrimSpace(cfg.Query) == "" {
		return errors.New("query is required when expected_value is set")
	}
	if cfg.TLSWarnDays < 0 {
		return errors.New("tls_warn_days cannot be negative")
	}
	return nil
}

func (p *postgresProber) Probe(ctx context.Context, raw json.RawMessage, timeout time.Duration, opts Options) Result {
	var cfg PostgresConfig
	if err := UnmarshalConfig(raw, &cfg); err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}
	if cfg.ExpectedValue != "" && strings.TrimSpace(cfg.Query) == "" {
		return Result{OK: false, ErrorMsg: "query is required when expected_value is set"}
	}
	connCfg, err := buildPostgresConnConfig(cfg)
	if err != nil {
		return Result{OK: false, ErrorMsg: TruncateString(err.Error(), 512)}
	}

	timeout = EffectiveTimeout(timeout, opts.DefaultTimeout)
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Validate primary host and all configured fallbacks for SSRF.
	if err := ValidateTargetHost(probeCtx, connCfg.Host, opts); err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}
	for _, fb := range connCfg.Fallbacks {
		if fb != nil && fb.Host != "" {
			if err := ValidateTargetHost(probeCtx, fb.Host, opts); err != nil {
				return Result{OK: false, ErrorMsg: err.Error()}
			}
		}
	}

	connCfg.ConnectTimeout = timeout
	var capture certCapture
	if connCfg.TLSConfig != nil {
		capture.wrap(connCfg.TLSConfig)
	}
	for _, fb := range connCfg.Fallbacks {
		if fb != nil && fb.TLSConfig != nil {
			capture.wrap(fb.TLSConfig)
		}
	}

	meta := map[string]any{
		"host":     connCfg.Host,
		"port":     int(connCfg.Port),
		"database": connCfg.Database,
	}
	res := Result{Meta: meta}

	start := time.Now()
	conn, err := pgx.ConnectConfig(probeCtx, connCfg)
	if err != nil {
		res.LatencyMS = RoundMS(time.Since(start))
		res.ErrorMsg = TruncateString(fmt.Sprintf("postgres connect failed: %v", err), 512)
		return res
	}
	defer func() {
		closeCtx, closeCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer closeCancel()
		_ = conn.Close(closeCtx)
	}()

	var tlsWarn bool
	if tc, ok := conn.PgConn().Conn().(*tls.Conn); ok {
		st := tc.ConnectionState()
		tlsWarn = applyTLSExpiry(&res, &st, cfg.TLSWarnDays)
	} else {
		tlsWarn = capture.apply(&res, cfg.TLSWarnDays)
	}

	if ver := conn.PgConn().ParameterStatus("server_version"); ver != "" {
		meta["server_version"] = ver
	}

	query := strings.TrimSpace(cfg.Query)
	if query == "" {
		if err := conn.Ping(probeCtx); err != nil {
			res.LatencyMS = RoundMS(time.Since(start))
			res.ErrorMsg = TruncateString(fmt.Sprintf("postgres ping failed: %v", err), 512)
			return res
		}
		meta["check"] = "ping"
	} else {
		tx, err := conn.BeginTx(probeCtx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
		if err != nil {
			res.LatencyMS = RoundMS(time.Since(start))
			res.ErrorMsg = TruncateString(fmt.Sprintf("postgres begin read-only tx failed: %v", err), 512)
			return res
		}
		defer func() {
			rbCtx, rbCancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer rbCancel()
			_ = tx.Rollback(rbCtx)
		}()

		var val any
		if err := tx.QueryRow(probeCtx, query).Scan(&val); err != nil {
			res.LatencyMS = RoundMS(time.Since(start))
			res.ErrorMsg = TruncateString(fmt.Sprintf("postgres query failed: %v", err), 512)
			return res
		}
		actual := formatScalarValue(val)
		meta["check"] = "query"
		meta["query_result"] = TruncateString(actual, 256)
		if cfg.ExpectedValue != "" && actual != cfg.ExpectedValue {
			res.LatencyMS = RoundMS(time.Since(start))
			res.ErrorMsg = fmt.Sprintf("postgres query returned %q (expected %q)", TruncateString(actual, 128), cfg.ExpectedValue)
			return res
		}
	}

	res.OK = true
	res.LatencyMS = RoundMS(time.Since(start))
	if tlsWarn {
		res.Degraded = true
		res.ErrorMsg = fmt.Sprintf("tls certificate expires in %d days", *res.TLSDaysLeft)
	}
	return res
}

// --- MySQL ---

// MySQLConfig configures a MySQL connectivity and optional read-only scalar check.
type MySQLConfig struct {
	DSN           string `json:"dsn,omitempty"`
	Host          string `json:"host,omitempty"`
	Port          int    `json:"port,omitempty"`
	User          string `json:"user,omitempty"`
	Password      string `json:"password,omitempty"`
	Database      string `json:"database,omitempty"`
	TLS           string `json:"tls,omitempty"` // false | true | skip-verify
	Query         string `json:"query,omitempty"`
	ExpectedValue string `json:"expected_value,omitempty"`
	TLSWarnDays   int    `json:"tls_warn_days,omitempty"`
}

type mysqlProber struct{}

func (p *mysqlProber) Type() domain.MonitorType { return domain.TypeMySQL }

func buildMySQLConfig(cfg MySQLConfig) (*mysql.Config, string, error) {
	var mc *mysql.Config
	var err error
	if dsn := strings.TrimSpace(cfg.DSN); dsn != "" {
		mc, err = mysql.ParseDSN(dsn)
		if err != nil {
			return nil, "", fmt.Errorf("invalid mysql dsn: %w", err)
		}
		if mc.Net == "" {
			mc.Net = "tcp"
		}
		if mc.Net != "tcp" && mc.Net != "tcp4" && mc.Net != "tcp6" {
			return nil, "", fmt.Errorf("unsupported mysql network %q (only tcp is allowed)", mc.Net)
		}
		if strings.TrimSpace(mc.Addr) == "" {
			return nil, "", errors.New("mysql dsn address is required")
		}
		return mc, strings.ToLower(strings.TrimSpace(cfg.TLS)), nil
	}

	host := strings.Trim(strings.TrimSpace(cfg.Host), "[]")
	if host == "" {
		return nil, "", errors.New("dsn or host is required")
	}
	if cfg.Port < 0 || cfg.Port > 65535 {
		return nil, "", errors.New("port must be between 1 and 65535")
	}
	port := cfg.Port
	if port == 0 {
		port = 3306
	}
	tlsMode := strings.ToLower(strings.TrimSpace(cfg.TLS))
	switch tlsMode {
	case "", "false", "true", "skip-verify":
	default:
		return nil, "", fmt.Errorf("invalid mysql tls mode %q (expected false, true, or skip-verify)", cfg.TLS)
	}

	mc = mysql.NewConfig()
	mc.Net = "tcp"
	mc.Addr = FormatHostPort(host, port)
	mc.User = cfg.User
	mc.Passwd = cfg.Password
	mc.DBName = cfg.Database
	return mc, tlsMode, nil
}

func (p *mysqlProber) ValidateConfig(raw json.RawMessage) error {
	var cfg MySQLConfig
	if err := UnmarshalConfig(raw, &cfg); err != nil {
		return err
	}
	if _, _, err := buildMySQLConfig(cfg); err != nil {
		return err
	}
	if cfg.ExpectedValue != "" && strings.TrimSpace(cfg.Query) == "" {
		return errors.New("query is required when expected_value is set")
	}
	if cfg.TLSWarnDays < 0 {
		return errors.New("tls_warn_days cannot be negative")
	}
	return nil
}

func (p *mysqlProber) Probe(ctx context.Context, raw json.RawMessage, timeout time.Duration, opts Options) Result {
	var cfg MySQLConfig
	if err := UnmarshalConfig(raw, &cfg); err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}
	if cfg.ExpectedValue != "" && strings.TrimSpace(cfg.Query) == "" {
		return Result{OK: false, ErrorMsg: "query is required when expected_value is set"}
	}
	mc, tlsMode, err := buildMySQLConfig(cfg)
	if err != nil {
		return Result{OK: false, ErrorMsg: TruncateString(err.Error(), 512)}
	}

	timeout = EffectiveTimeout(timeout, opts.DefaultTimeout)
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	host := splitAddrHost(mc.Addr)
	if err := ValidateTargetHost(probeCtx, host, opts); err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}

	mc.Timeout = timeout
	mc.ReadTimeout = timeout
	mc.WriteTimeout = timeout

	var capture certCapture
	var tlsRegKey string
	if tlsMode == "" && (mc.TLSConfig == "true" || mc.TLSConfig == "skip-verify") {
		tlsMode = mc.TLSConfig
	}
	switch tlsMode {
	case "true", "skip-verify":
		var rnd [8]byte
		_, _ = rand.Read(rnd[:])
		tlsRegKey = "anbo-" + hex.EncodeToString(rnd[:])
		tlsCfg := capture.wrap(&tls.Config{
			InsecureSkipVerify: tlsMode == "skip-verify",
			ServerName:         host,
			MinVersion:         tls.VersionTLS12,
		})
		if err := mysql.RegisterTLSConfig(tlsRegKey, tlsCfg); err != nil {
			return Result{OK: false, ErrorMsg: TruncateString(fmt.Sprintf("mysql tls setup failed: %v", err), 512)}
		}
		defer mysql.DeregisterTLSConfig(tlsRegKey)
		mc.TLSConfig = tlsRegKey
	case "false":
		mc.TLSConfig = "false"
	default:
		// Preserve DSN TLSConfig when cfg.TLS is empty.
		if mc.TLSConfig == "" {
			mc.TLSConfig = "false"
		}
	}

	connector, err := mysql.NewConnector(mc)
	if err != nil {
		return Result{OK: false, ErrorMsg: TruncateString(fmt.Sprintf("mysql connector init failed: %v", err), 512)}
	}
	db := sql.OpenDB(connector)
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(0)
	defer db.Close()

	meta := map[string]any{
		"addr":     mc.Addr,
		"database": mc.DBName,
	}
	res := Result{Meta: meta}

	start := time.Now()
	query := strings.TrimSpace(cfg.Query)
	if query == "" {
		if err := db.PingContext(probeCtx); err != nil {
			res.LatencyMS = RoundMS(time.Since(start))
			res.ErrorMsg = TruncateString(fmt.Sprintf("mysql ping failed: %v", err), 512)
			return res
		}
		meta["check"] = "ping"
	} else {
		tx, err := db.BeginTx(probeCtx, &sql.TxOptions{ReadOnly: true})
		if err != nil {
			res.LatencyMS = RoundMS(time.Since(start))
			res.ErrorMsg = TruncateString(fmt.Sprintf("mysql begin read-only tx failed: %v", err), 512)
			return res
		}
		defer func() { _ = tx.Rollback() }()

		var val any
		if err := tx.QueryRowContext(probeCtx, query).Scan(&val); err != nil {
			res.LatencyMS = RoundMS(time.Since(start))
			res.ErrorMsg = TruncateString(fmt.Sprintf("mysql query failed: %v", err), 512)
			return res
		}
		actual := formatScalarValue(val)
		meta["check"] = "query"
		meta["query_result"] = TruncateString(actual, 256)
		if cfg.ExpectedValue != "" && actual != cfg.ExpectedValue {
			res.LatencyMS = RoundMS(time.Since(start))
			res.ErrorMsg = fmt.Sprintf("mysql query returned %q (expected %q)", TruncateString(actual, 128), cfg.ExpectedValue)
			return res
		}
	}

	tlsWarn := capture.apply(&res, cfg.TLSWarnDays)
	res.OK = true
	res.LatencyMS = RoundMS(time.Since(start))
	if tlsWarn {
		res.Degraded = true
		res.ErrorMsg = fmt.Sprintf("tls certificate expires in %d days", *res.TLSDaysLeft)
	}
	return res
}

// --- MongoDB ---

// MongoConfig configures a MongoDB connectivity check using mongo-driver/v2.
type MongoConfig struct {
	URI           string `json:"uri,omitempty"`
	Host          string `json:"host,omitempty"`
	Port          int    `json:"port,omitempty"`
	Username      string `json:"username,omitempty"`
	Password      string `json:"password,omitempty"`
	AuthSource    string `json:"auth_source,omitempty"`
	TLS           bool   `json:"tls,omitempty"`
	TLSSkipVerify bool   `json:"tls_skip_verify,omitempty"`
	ServerName    string `json:"server_name,omitempty"`
	TLSWarnDays   int    `json:"tls_warn_days,omitempty"`
}

type mongoProber struct{}

func (p *mongoProber) Type() domain.MonitorType { return domain.TypeMongoDB }

func buildMongoClientOptions(cfg MongoConfig) (*options.ClientOptions, []string, error) {
	var ssrfHosts []string
	var clientOpts *options.ClientOptions

	if uri := strings.TrimSpace(cfg.URI); uri != "" {
		u, err := url.Parse(uri)
		if err != nil {
			return nil, nil, fmt.Errorf("invalid mongodb uri: %w", err)
		}
		if u.Scheme != "mongodb" && u.Scheme != "mongodb+srv" {
			return nil, nil, fmt.Errorf("invalid mongodb uri scheme %q", u.Scheme)
		}
		if u.Hostname() != "" {
			ssrfHosts = append(ssrfHosts, u.Hostname())
		}
		clientOpts = options.Client().ApplyURI(uri)
		if err := clientOpts.Validate(); err != nil {
			return nil, nil, fmt.Errorf("invalid mongodb uri options: %w", err)
		}
		for _, h := range clientOpts.Hosts {
			if host := splitAddrHost(h); host != "" {
				ssrfHosts = append(ssrfHosts, host)
			}
		}
		return clientOpts, ssrfHosts, nil
	}

	host := strings.Trim(strings.TrimSpace(cfg.Host), "[]")
	if host == "" {
		return nil, nil, errors.New("uri or host is required")
	}
	if cfg.Port < 0 || cfg.Port > 65535 {
		return nil, nil, errors.New("port must be between 1 and 65535")
	}
	port := cfg.Port
	if port == 0 {
		port = 27017
	}
	ssrfHosts = append(ssrfHosts, host)

	clientOpts = options.Client().SetHosts([]string{FormatHostPort(host, port)})
	if cfg.Username != "" {
		cred := options.Credential{
			Username:   cfg.Username,
			Password:   cfg.Password,
			AuthSource: cfg.AuthSource,
		}
		clientOpts.SetAuth(cred)
	}
	return clientOpts, ssrfHosts, nil
}

func (p *mongoProber) ValidateConfig(raw json.RawMessage) error {
	var cfg MongoConfig
	if err := UnmarshalConfig(raw, &cfg); err != nil {
		return err
	}
	if _, _, err := buildMongoClientOptions(cfg); err != nil {
		return err
	}
	if cfg.TLSWarnDays < 0 {
		return errors.New("tls_warn_days cannot be negative")
	}
	return nil
}

func (p *mongoProber) Probe(ctx context.Context, raw json.RawMessage, timeout time.Duration, opts Options) Result {
	var cfg MongoConfig
	if err := UnmarshalConfig(raw, &cfg); err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}
	clientOpts, ssrfHosts, err := buildMongoClientOptions(cfg)
	if err != nil {
		return Result{OK: false, ErrorMsg: TruncateString(err.Error(), 512)}
	}

	timeout = EffectiveTimeout(timeout, opts.DefaultTimeout)
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	for _, h := range ssrfHosts {
		if err := ValidateTargetHost(probeCtx, h, opts); err != nil {
			return Result{OK: false, ErrorMsg: err.Error()}
		}
	}

	clientOpts.SetConnectTimeout(timeout)
	clientOpts.SetServerSelectionTimeout(timeout)
	clientOpts.SetTimeout(timeout)

	var capture certCapture
	if cfg.TLS || clientOpts.TLSConfig != nil {
		var tlsCfg *tls.Config
		if clientOpts.TLSConfig != nil {
			tlsCfg = clientOpts.TLSConfig.Clone()
		} else {
			tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12}
		}
		if cfg.TLSSkipVerify {
			tlsCfg.InsecureSkipVerify = true
		}
		if sni := strings.TrimSpace(cfg.ServerName); sni != "" {
			tlsCfg.ServerName = sni
		}
		clientOpts.SetTLSConfig(capture.wrap(tlsCfg))
	}

	meta := map[string]any{
		"hosts": clientOpts.Hosts,
		"tls":   cfg.TLS || clientOpts.TLSConfig != nil,
	}
	res := Result{Meta: meta}

	start := time.Now()
	client, err := mongo.Connect(clientOpts)
	if err != nil {
		res.LatencyMS = RoundMS(time.Since(start))
		res.ErrorMsg = TruncateString(fmt.Sprintf("mongodb connect failed: %v", err), 512)
		return res
	}
	defer func() {
		closeCtx, closeCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer closeCancel()
		_ = client.Disconnect(closeCtx)
	}()

	if err := client.Ping(probeCtx, readpref.Primary()); err != nil {
		res.LatencyMS = RoundMS(time.Since(start))
		res.ErrorMsg = TruncateString(fmt.Sprintf("mongodb ping failed: %v", err), 512)
		return res
	}

	// Best-effort hello check to expose role/replica-set metadata without requiring admin rights.
	var helloDoc bson.M
	if err := client.Database("admin").RunCommand(probeCtx, bson.D{{Key: "hello", Value: 1}}).Decode(&helloDoc); err == nil {
		if v, ok := helloDoc["isWritablePrimary"]; ok {
			meta["is_primary"] = v
		}
		if v, ok := helloDoc["setName"]; ok {
			meta["replica_set"] = v
		}
	}

	tlsWarn := capture.apply(&res, cfg.TLSWarnDays)
	res.OK = true
	res.LatencyMS = RoundMS(time.Since(start))
	if tlsWarn {
		res.Degraded = true
		res.ErrorMsg = fmt.Sprintf("tls certificate expires in %d days", *res.TLSDaysLeft)
	}
	return res
}
