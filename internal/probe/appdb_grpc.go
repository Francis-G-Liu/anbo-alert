package probe

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"anbo-alert/internal/domain"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

// NewAppDBProbers returns all 13 app, RPC, mail, database, infrastructure, and passive probers.
func NewAppDBProbers() []Prober {
	return []Prober{
		&grpcProber{},
		&mqttProber{},
		&smtpProber{},
		&imapProber{},
		&pop3Prober{},
		&sshProber{},
		&ftpProber{},
		&redisProber{},
		&postgresProber{},
		&mysqlProber{},
		&mongoProber{},
		&dockerProber{},
		&heartbeatProber{},
	}
}

// GRPCConfig configures a gRPC Health Checking Protocol (grpc.health.v1.Health) probe.
type GRPCConfig struct {
	Target         string            `json:"target,omitempty"`
	Host           string            `json:"host,omitempty"`
	Port           int               `json:"port,omitempty"`
	Service        string            `json:"service,omitempty"`
	TLS            bool              `json:"tls,omitempty"`
	TLSSkipVerify  bool              `json:"tls_skip_verify,omitempty"`
	ServerName     string            `json:"server_name,omitempty"`
	Metadata       map[string]string `json:"metadata,omitempty"`
	ExpectedStatus string            `json:"expected_status,omitempty"`
	TLSWarnDays    int               `json:"tls_warn_days,omitempty"`
}

type grpcProber struct{}

func (p *grpcProber) Type() domain.MonitorType { return domain.TypeGRPC }

func (p *grpcProber) resolveTarget(cfg GRPCConfig) (target string, host string, port int, err error) {
	if raw := strings.TrimSpace(cfg.Target); raw != "" {
		// Strip standard gRPC resolver prefixes before parsing host/port.
		stripped := raw
		switch {
		case strings.HasPrefix(stripped, "dns:///"):
			stripped = strings.TrimPrefix(stripped, "dns:///")
		case strings.HasPrefix(stripped, "passthrough:///"):
			stripped = strings.TrimPrefix(stripped, "passthrough:///")
		case strings.HasPrefix(stripped, "unix://"):
			return "", "", 0, errors.New("unix:// targets are not permitted for grpc probe")
		case strings.Contains(stripped, "://"):
			return "", "", 0, fmt.Errorf("unsupported grpc target scheme in %q", raw)
		}

		h, portStr, splitErr := net.SplitHostPort(stripped)
		if splitErr == nil {
			pt, convErr := strconv.Atoi(portStr)
			if convErr != nil || pt < 1 || pt > 65535 {
				return "", "", 0, fmt.Errorf("invalid grpc port %q", portStr)
			}
			h = strings.Trim(h, "[]")
			if h == "" {
				return "", "", 0, errors.New("grpc target host is required")
			}
			return raw, h, pt, nil
		}

		// Target has no port; treat as host with default port.
		h = strings.Trim(stripped, "[]")
		if h == "" {
			return "", "", 0, errors.New("grpc target host is required")
		}
		pt := defaultGRPCPort(cfg.Port, cfg.TLS)
		return FormatHostPort(h, pt), h, pt, nil
	}

	h := strings.Trim(strings.TrimSpace(cfg.Host), "[]")
	if h == "" {
		return "", "", 0, errors.New("target or host is required")
	}
	if cfg.Port < 0 || cfg.Port > 65535 {
		return "", "", 0, errors.New("port must be between 1 and 65535")
	}
	pt := defaultGRPCPort(cfg.Port, cfg.TLS)
	return FormatHostPort(h, pt), h, pt, nil
}

func defaultGRPCPort(port int, useTLS bool) int {
	if port > 0 {
		return port
	}
	if useTLS {
		return 443
	}
	return 50051
}

func normalizeGRPCExpectedStatus(s string) (string, error) {
	s = strings.ToUpper(strings.TrimSpace(s))
	if s == "" {
		return healthpb.HealthCheckResponse_SERVING.String(), nil
	}
	if _, ok := healthpb.HealthCheckResponse_ServingStatus_value[s]; !ok {
		return "", fmt.Errorf("invalid expected_status %q (expected SERVING, NOT_SERVING, UNKNOWN, or SERVICE_UNKNOWN)", s)
	}
	return s, nil
}

func (p *grpcProber) ValidateConfig(raw json.RawMessage) error {
	var cfg GRPCConfig
	if err := UnmarshalConfig(raw, &cfg); err != nil {
		return err
	}
	if _, _, _, err := p.resolveTarget(cfg); err != nil {
		return err
	}
	if _, err := normalizeGRPCExpectedStatus(cfg.ExpectedStatus); err != nil {
		return err
	}
	if cfg.TLSWarnDays < 0 {
		return errors.New("tls_warn_days cannot be negative")
	}
	return nil
}

func (p *grpcProber) Probe(ctx context.Context, raw json.RawMessage, timeout time.Duration, opts Options) Result {
	var cfg GRPCConfig
	if err := UnmarshalConfig(raw, &cfg); err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}
	target, host, port, err := p.resolveTarget(cfg)
	if err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}
	expectedStatus, err := normalizeGRPCExpectedStatus(cfg.ExpectedStatus)
	if err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}

	timeout = EffectiveTimeout(timeout, opts.DefaultTimeout)
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if err := ValidateTargetHost(probeCtx, host, opts); err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}

	dialOpts := []grpc.DialOption{}
	if cfg.TLS {
		serverName := strings.TrimSpace(cfg.ServerName)
		if serverName == "" {
			serverName = host
		}
		tlsCfg := &tls.Config{
			InsecureSkipVerify: cfg.TLSSkipVerify,
			ServerName:         serverName,
			MinVersion:         tls.VersionTLS12,
		}
		dialOpts = append(dialOpts, grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)))
	} else {
		dialOpts = append(dialOpts, grpc.WithTransportCredentials(insecure.NewCredentials()))
	}

	start := time.Now()
	conn, err := grpc.NewClient(target, dialOpts...)
	if err != nil {
		return Result{
			OK:        false,
			LatencyMS: RoundMS(time.Since(start)),
			ErrorMsg:  TruncateString(fmt.Sprintf("grpc client init failed: %v", err), 512),
		}
	}
	defer conn.Close()

	callCtx := probeCtx
	if len(cfg.Metadata) > 0 {
		callCtx = metadata.NewOutgoingContext(callCtx, metadata.New(cfg.Metadata))
	}

	var pr peer.Peer
	client := healthpb.NewHealthClient(conn)
	rpcStart := time.Now()
	resp, rpcErr := client.Check(callCtx, &healthpb.HealthCheckRequest{Service: cfg.Service}, grpc.Peer(&pr))
	totalDur := time.Since(start)
	rpcDur := time.Since(rpcStart)

	meta := map[string]any{
		"target":          target,
		"port":            port,
		"service":         cfg.Service,
		"expected_status": expectedStatus,
		"tls":             cfg.TLS,
	}
	res := Result{
		LatencyMS: RoundMS(totalDur),
		Timing: map[string]float64{
			"check_ms": RoundMS(rpcDur),
		},
		Meta: meta,
	}

	var tlsWarn bool
	if cfg.TLS && pr.AuthInfo != nil {
		if tlsInfo, ok := pr.AuthInfo.(credentials.TLSInfo); ok {
			var tlsMeta map[string]any
			res.TLSExpiresAt, res.TLSDaysLeft, tlsMeta, tlsWarn = ParseTLSExpiry(tlsInfo.State, cfg.TLSWarnDays)
			for k, v := range tlsMeta {
				meta[k] = v
			}
		}
	}

	if rpcErr != nil {
		st, ok := status.FromError(rpcErr)
		if ok {
			meta["grpc_code"] = st.Code().String()
			res.StatusCode = int(st.Code())
			res.ErrorMsg = TruncateString(fmt.Sprintf("grpc health check failed (%s): %s", st.Code().String(), st.Message()), 512)
		} else {
			res.ErrorMsg = TruncateString(fmt.Sprintf("grpc health check failed: %v", rpcErr), 512)
		}
		return res
	}

	actualStatus := resp.GetStatus().String()
	meta["serving_status"] = actualStatus
	res.StatusCode = int(resp.GetStatus())

	if actualStatus != expectedStatus {
		res.OK = false
		res.ErrorMsg = fmt.Sprintf("grpc status %s (expected %s)", actualStatus, expectedStatus)
		return res
	}

	res.OK = true
	if tlsWarn {
		res.Degraded = true
		res.ErrorMsg = fmt.Sprintf("tls certificate expires in %d days", *res.TLSDaysLeft)
	}
	return res
}
