package probe

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"strings"
	"time"

	"github.com/beevik/ntp"

	"anbo-alert/internal/domain"
)

type ntpConfig struct {
	Host         string   `json:"host"`
	Port         int      `json:"port"`
	MaxOffsetMS  *float64 `json:"max_offset_ms"`
	FailOnOffset bool     `json:"fail_on_offset"`
}

type ntpProber struct{}

func (p *ntpProber) Type() domain.MonitorType { return domain.TypeNTP }

func (p *ntpProber) ValidateConfig(raw json.RawMessage) error {
	var cfg ntpConfig
	if err := UnmarshalConfig(raw, &cfg); err != nil {
		return err
	}
	if strings.TrimSpace(cfg.Host) == "" {
		return errors.New("host is required")
	}
	if cfg.Port < 0 || cfg.Port > 65535 {
		return errors.New("port must be between 1 and 65535")
	}
	if cfg.MaxOffsetMS != nil && *cfg.MaxOffsetMS < 0 {
		return errors.New("max_offset_ms must be >= 0")
	}
	return nil
}

func (p *ntpProber) Probe(ctx context.Context, raw json.RawMessage, timeout time.Duration, opts Options) Result {
	var cfg ntpConfig
	if err := UnmarshalConfig(raw, &cfg); err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}
	if err := p.ValidateConfig(raw); err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}

	host := strings.Trim(strings.TrimSpace(cfg.Host), "[]")
	port := cfg.Port
	if port == 0 {
		port = 123
	}
	maxOffsetMS := 500.0
	if cfg.MaxOffsetMS != nil {
		maxOffsetMS = *cfg.MaxOffsetMS
	}

	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if err := ValidateTargetHost(probeCtx, host, opts); err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}

	addr := FormatHostPort(host, port)
	dialFn := safeDialContext(opts)
	ntpOpts := ntp.QueryOptions{
		Timeout: timeout,
		Dialer: func(_, remoteAddress string) (net.Conn, error) {
			return dialFn(probeCtx, "udp", remoteAddress)
		},
	}

	start := time.Now()
	resp, err := ntp.QueryWithOptions(addr, ntpOpts)
	total := time.Since(start)
	if err != nil {
		return Result{
			OK:        false,
			LatencyMS: RoundMS(total),
			Timing:    map[string]float64{"total_ms": RoundMS(total)},
			Meta: map[string]any{
				"host": host,
				"port": port,
			},
			ErrorMsg: TruncateString(err.Error(), 512),
		}
	}

	offsetMS := RoundMS(resp.ClockOffset)
	rttMS := RoundMS(resp.RTT)
	meta := map[string]any{
		"host":           host,
		"port":           port,
		"offset_ms":      offsetMS,
		"rtt_ms":         rttMS,
		"stratum":        resp.Stratum,
		"precision":      resp.Precision.String(),
		"precision_ns":   resp.Precision.Nanoseconds(),
		"leap_indicator": int(resp.Leap),
		"reference_id":   fmt.Sprintf("0x%08x", resp.ReferenceID),
		"max_offset_ms":  maxOffsetMS,
		"server_time":    resp.Time.UTC().Format(time.RFC3339Nano),
	}
	timing := map[string]float64{
		"rtt_ms":   rttMS,
		"total_ms": RoundMS(total),
	}

	if err := resp.Validate(); err != nil {
		return Result{
			OK:        false,
			LatencyMS: RoundMS(total),
			Timing:    timing,
			Meta:      meta,
			ErrorMsg:  fmt.Sprintf("invalid ntp response: %s", TruncateString(err.Error(), 400)),
		}
	}

	res := Result{
		OK:        true,
		LatencyMS: rttMS,
		Timing:    timing,
		Meta:      meta,
	}
	if res.LatencyMS == 0 {
		res.LatencyMS = RoundMS(total)
	}
	if math.Abs(offsetMS) > maxOffsetMS {
		msg := fmt.Sprintf("ntp clock offset %.2fms exceeds threshold %.2fms", offsetMS, maxOffsetMS)
		if cfg.FailOnOffset {
			res.OK = false
			res.ErrorMsg = msg
		} else {
			res.Degraded = true
			res.ErrorMsg = msg
		}
	}
	return res
}
