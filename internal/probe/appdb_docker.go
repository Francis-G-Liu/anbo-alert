package probe

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"anbo-alert/internal/domain"
)

// DockerConfig configures a Docker Engine HTTP API container health check.
type DockerConfig struct {
	Endpoint       string            `json:"endpoint,omitempty"`
	Container      string            `json:"container"`
	ExpectedState  string            `json:"expected_state,omitempty"`
	RequireHealthy bool              `json:"require_healthy,omitempty"`
	TLSSkipVerify  bool              `json:"tls_skip_verify,omitempty"`
	Headers        map[string]string `json:"headers,omitempty"`
	TLSWarnDays    int               `json:"tls_warn_days,omitempty"`
}

type dockerInspectResponse struct {
	ID           string `json:"Id"`
	Name         string `json:"Name"`
	Image        string `json:"Image"`
	RestartCount int    `json:"RestartCount"`
	Config       struct {
		Image string `json:"Image"`
	} `json:"Config"`
	State struct {
		Status    string `json:"Status"`
		Running   bool   `json:"Running"`
		StartedAt string `json:"StartedAt"`
		Health    *struct {
			Status string `json:"Status"`
		} `json:"Health"`
	} `json:"State"`
}

type dockerProber struct{}

func (p *dockerProber) Type() domain.MonitorType { return domain.TypeDocker }

func parseDockerEndpoint(raw string) (baseURL string, unixSocket string, host string, err error) {
	ep := strings.TrimSpace(raw)
	if ep == "" {
		ep = "unix:///var/run/docker.sock"
	}
	if strings.HasPrefix(ep, "unix://") {
		sockPath := strings.TrimPrefix(ep, "unix://")
		if sockPath == "" {
			return "", "", "", errors.New("docker unix socket path is empty")
		}
		return "http://docker", sockPath, "", nil
	}
	if strings.HasPrefix(ep, "tcp://") {
		ep = "http://" + strings.TrimPrefix(ep, "tcp://")
	}
	u, err := url.Parse(ep)
	if err != nil {
		return "", "", "", fmt.Errorf("invalid docker endpoint: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", "", "", fmt.Errorf("unsupported docker endpoint scheme %q (expected unix, tcp, http, or https)", u.Scheme)
	}
	if u.Hostname() == "" {
		return "", "", "", errors.New("docker endpoint host is required")
	}
	return strings.TrimRight(u.String(), "/"), "", u.Hostname(), nil
}

func (p *dockerProber) ValidateConfig(raw json.RawMessage) error {
	var cfg DockerConfig
	if err := UnmarshalConfig(raw, &cfg); err != nil {
		return err
	}
	if _, _, _, err := parseDockerEndpoint(cfg.Endpoint); err != nil {
		return err
	}
	container := strings.TrimSpace(cfg.Container)
	if container == "" {
		return errors.New("container name or ID is required")
	}
	if strings.ContainsAny(container, "/?#\\") || container == "." || container == ".." {
		return errors.New("invalid container name or ID")
	}
	if cfg.TLSWarnDays < 0 {
		return errors.New("tls_warn_days cannot be negative")
	}
	return nil
}

func (p *dockerProber) Probe(ctx context.Context, raw json.RawMessage, timeout time.Duration, opts Options) Result {
	// Defense in depth: Registry also checks opts.EnableDocker.
	if !opts.EnableDocker {
		return Result{OK: false, ErrorMsg: "docker probe disabled by server policy (ANBO_ENABLE_DOCKER_PROBE=false)"}
	}

	var cfg DockerConfig
	if err := UnmarshalConfig(raw, &cfg); err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}
	if err := p.ValidateConfig(raw); err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}

	baseURL, unixSocket, host, _ := parseDockerEndpoint(cfg.Endpoint)
	container := strings.TrimSpace(cfg.Container)
	expectedState := strings.ToLower(strings.TrimSpace(cfg.ExpectedState))
	if expectedState == "" {
		expectedState = "running"
	}

	timeout = EffectiveTimeout(timeout, opts.DefaultTimeout)
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if unixSocket == "" {
		if err := ValidateTargetHost(probeCtx, host, opts); err != nil {
			return Result{OK: false, ErrorMsg: err.Error()}
		}
	}

	transport := &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: cfg.TLSSkipVerify,
			MinVersion:         tls.VersionTLS12,
		},
	}
	if unixSocket != "" {
		transport.DialContext = func(dialCtx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(dialCtx, "unix", unixSocket)
		}
	} else {
		transport.DialContext = (&net.Dialer{}).DialContext
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	reqURL := baseURL + "/containers/" + url.PathEscape(container) + "/json"
	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, reqURL, nil)
	if err != nil {
		return Result{OK: false, ErrorMsg: TruncateString(err.Error(), 512)}
	}
	for k, v := range cfg.Headers {
		if hasCRLF(k) || hasCRLF(v) {
			continue
		}
		req.Header.Set(k, v)
	}

	start := time.Now()
	resp, err := client.Do(req)
	latency := time.Since(start)
	if err != nil {
		return Result{
			OK:        false,
			LatencyMS: RoundMS(latency),
			ErrorMsg:  TruncateString(fmt.Sprintf("docker api request failed: %v", err), 512),
		}
	}
	defer resp.Body.Close()

	meta := map[string]any{
		"container":      container,
		"expected_state": expectedState,
	}
	res := Result{
		LatencyMS:  RoundMS(latency),
		StatusCode: resp.StatusCode,
		Meta:       meta,
	}
	tlsWarn := false
	if resp.TLS != nil {
		tlsWarn = applyTLSExpiry(&res, resp.TLS, cfg.TLSWarnDays)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		res.ErrorMsg = TruncateString(fmt.Sprintf("docker api read body failed: %v", err), 512)
		return res
	}
	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode == http.StatusNotFound {
			res.ErrorMsg = fmt.Sprintf("docker container %q not found (404)", container)
		} else {
			res.ErrorMsg = TruncateString(fmt.Sprintf("docker api returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body))), 512)
		}
		return res
	}

	var info dockerInspectResponse
	if err := json.Unmarshal(body, &info); err != nil {
		res.ErrorMsg = TruncateString(fmt.Sprintf("docker api invalid JSON response: %v", err), 512)
		return res
	}

	shortID := info.ID
	if len(shortID) > 12 {
		shortID = shortID[:12]
	}
	image := info.Config.Image
	if image == "" {
		image = info.Image
	}
	state := strings.ToLower(info.State.Status)
	healthStatus := "none"
	if info.State.Health != nil && info.State.Health.Status != "" {
		healthStatus = strings.ToLower(info.State.Health.Status)
	}

	meta["container_id"] = shortID
	meta["container_name"] = strings.TrimPrefix(info.Name, "/")
	meta["state"] = state
	meta["health_status"] = healthStatus
	meta["image"] = image
	meta["started_at"] = info.State.StartedAt
	meta["restart_count"] = info.RestartCount

	if state != expectedState {
		res.OK = false
		res.ErrorMsg = fmt.Sprintf("container %s state is %q (expected %q)", container, state, expectedState)
		return res
	}
	if cfg.RequireHealthy && info.State.Health != nil && healthStatus != "" && healthStatus != "healthy" {
		res.OK = false
		res.ErrorMsg = fmt.Sprintf("container %s health status is %q (expected healthy)", container, healthStatus)
		return res
	}

	res.OK = true
	if tlsWarn {
		res.Degraded = true
		res.ErrorMsg = fmt.Sprintf("tls certificate expires in %d days", *res.TLSDaysLeft)
	}
	return res
}
