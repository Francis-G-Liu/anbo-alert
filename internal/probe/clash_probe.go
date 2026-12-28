package probe

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/metacubex/mihomo/adapter"

	"anbo-alert/internal/clash"
	"anbo-alert/internal/domain"
)

// ClashConfig matches the domain.TypeClashProxy schema in catalog.go verbatim.
type ClashConfig struct {
	Proxy               map[string]any `json:"proxy,omitempty"`
	ProxyURI            string         `json:"proxy_uri,omitempty"`
	TestURL             string         `json:"test_url,omitempty"`
	ExpectedStatus      string         `json:"expected_status,omitempty"`
	MaxLatencyMS        float64        `json:"max_latency_ms,omitempty"`
	CheckSpeed          bool           `json:"check_speed,omitempty"`
	SpeedTestURL        string         `json:"speed_test_url,omitempty"`
	SpeedMaxBytes       int64          `json:"speed_max_bytes,omitempty"`
	SpeedMaxDurationSec int            `json:"speed_max_duration_sec,omitempty"`
	MinSpeedMbps        float64        `json:"min_speed_mbps,omitempty"`
	FailOnSlow          bool           `json:"fail_on_slow,omitempty"`
	CheckExitIP         bool           `json:"check_exit_ip,omitempty"`
	ExitIPURL           string         `json:"exit_ip_url,omitempty"`
}

type clashProber struct{}

// NewClashProber returns the Prober implementation for domain.TypeClashProxy.
func NewClashProber() Prober {
	return &clashProber{}
}

func (p *clashProber) Type() domain.MonitorType { return domain.TypeClashProxy }

func (p *clashProber) ValidateConfig(raw json.RawMessage) error {
	var cfg ClashConfig
	if err := UnmarshalConfig(raw, &cfg); err != nil {
		return err
	}
	if len(cfg.Proxy) == 0 && strings.TrimSpace(cfg.ProxyURI) == "" {
		return errors.New("either proxy or proxy_uri is required")
	}

	parsed, err := clash.ParseSingleProxy(cfg.Proxy, cfg.ProxyURI)
	if err != nil {
		return err
	}
	proxy, err := adapter.ParseProxy(parsed.Mapping)
	if err != nil {
		return fmt.Errorf("invalid proxy config: %w", err)
	}
	_ = proxy.Close()

	if err := validateOptionalHTTPURL("test_url", cfg.TestURL); err != nil {
		return err
	}
	if err := validateOptionalHTTPURL("speed_test_url", cfg.SpeedTestURL); err != nil {
		return err
	}
	if err := validateOptionalHTTPURL("exit_ip_url", cfg.ExitIPURL); err != nil {
		return err
	}
	if cfg.MaxLatencyMS < 0 {
		return errors.New("max_latency_ms must be >= 0")
	}
	if cfg.MinSpeedMbps < 0 {
		return errors.New("min_speed_mbps must be >= 0")
	}
	if cfg.SpeedMaxBytes < 0 || cfg.SpeedMaxBytes > clash.MaxSpeedMaxBytes {
		return fmt.Errorf("speed_max_bytes must be between 0 and %d", clash.MaxSpeedMaxBytes)
	}
	if cfg.SpeedMaxDurationSec < 0 || cfg.SpeedMaxDurationSec > 60 {
		return errors.New("speed_max_duration_sec must be between 0 and 60")
	}
	return nil
}

func (p *clashProber) Probe(ctx context.Context, raw json.RawMessage, timeout time.Duration, opts Options) Result {
	var cfg ClashConfig
	if err := UnmarshalConfig(raw, &cfg); err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}
	parsed, err := clash.ParseSingleProxy(cfg.Proxy, cfg.ProxyURI)
	if err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}

	testURL := strings.TrimSpace(cfg.TestURL)
	if testURL == "" {
		testURL = clash.DefaultTestURL
	}
	testOpts := clash.TestOptions{
		TestURL:          testURL,
		ExpectedStatus:   cfg.ExpectedStatus,
		Timeout:          EffectiveTimeout(timeout, opts.DefaultTimeout),
		CheckSpeed:       cfg.CheckSpeed,
		SpeedTestURL:     cfg.SpeedTestURL,
		SpeedMaxBytes:    cfg.SpeedMaxBytes,
		SpeedMaxDuration: time.Duration(cfg.SpeedMaxDurationSec) * time.Second,
		CheckExitIP:      cfg.CheckExitIP,
		ExitIPURL:        cfg.ExitIPURL,
		AllowPrivateIPs:  opts.AllowPrivateIPs,
		BlockMetadataIPs: opts.BlockMetadataIPs,
	}

	res := clash.TestProxy(ctx, parsed.Mapping, testOpts)
	meta := map[string]any{
		"name":     res.Name,
		"protocol": res.Protocol,
		"server":   res.Server,
		"port":     res.Port,
		"test_url": testURL,
	}
	if res.ExitIP != "" {
		meta["exit_ip"] = res.ExitIP
	}
	if cfg.CheckSpeed {
		meta["speed_mbps"] = res.SpeedMbps
		meta["speed_mbytes_per_sec"] = res.SpeedMBps
		meta["speed_bytes"] = res.SpeedBytes
		meta["speed_duration_sec"] = res.SpeedDurationS
		if res.SpeedError != "" {
			meta["speed_error"] = res.SpeedError
		}
	}

	out := Result{
		LatencyMS:  res.LatencyMS,
		StatusCode: res.StatusCode,
		Timing: map[string]float64{
			"ttfb_ms": res.TTFBMS,
		},
		Meta: meta,
	}
	if !res.Available {
		out.OK = false
		out.ErrorMsg = res.ErrorMsg
		return out
	}

	var slowReasons []string
	if cfg.MaxLatencyMS > 0 && res.LatencyMS > cfg.MaxLatencyMS {
		slowReasons = append(slowReasons, fmt.Sprintf("latency %.2fms exceeds max %.2fms", res.LatencyMS, cfg.MaxLatencyMS))
	}
	if cfg.CheckSpeed && cfg.MinSpeedMbps > 0 {
		if res.SpeedError != "" && res.SpeedBytes == 0 {
			slowReasons = append(slowReasons, fmt.Sprintf("speed test failed: %s", res.SpeedError))
		} else if res.SpeedMbps < cfg.MinSpeedMbps {
			slowReasons = append(slowReasons, fmt.Sprintf("speed %.2f Mbps below min %.2f Mbps", res.SpeedMbps, cfg.MinSpeedMbps))
		}
	}

	if len(slowReasons) > 0 {
		out.ErrorMsg = strings.Join(slowReasons, "; ")
		if cfg.FailOnSlow {
			out.OK = false
			return out
		}
		out.OK = true
		out.Degraded = true
		return out
	}

	out.OK = true
	return out
}

func validateOptionalHTTPURL(field, raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid %s: %w", field, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("%s scheme must be http or https", field)
	}
	if strings.TrimSpace(u.Hostname()) == "" {
		return fmt.Errorf("%s host is required", field)
	}
	return nil
}
