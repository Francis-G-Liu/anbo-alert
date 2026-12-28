package probe

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"anbo-alert/internal/domain"
)

const (
	defaultTCPMaxReadBytes = 4096
	maxTCPMaxReadBytes     = 1 << 20 // 1 MB
)

type tcpConfig struct {
	Host         string `json:"host"`
	Port         int    `json:"port"`
	Send         string `json:"send"`
	Expect       string `json:"expect"`
	MaxReadBytes int    `json:"max_read_bytes"`
}

type tcpProber struct{}

func (p *tcpProber) Type() domain.MonitorType { return domain.TypeTCP }

func (p *tcpProber) ValidateConfig(raw json.RawMessage) error {
	var cfg tcpConfig
	if err := UnmarshalConfig(raw, &cfg); err != nil {
		return err
	}
	if strings.TrimSpace(cfg.Host) == "" {
		return errors.New("host is required")
	}
	if cfg.Port < 1 || cfg.Port > 65535 {
		return errors.New("port must be between 1 and 65535")
	}
	if cfg.MaxReadBytes < 0 {
		return errors.New("max_read_bytes must be >= 0")
	}
	if _, err := DecodePayload(cfg.Send); err != nil {
		return fmt.Errorf("invalid send payload: %w", err)
	}
	if err := validateExpectSyntax(cfg.Expect); err != nil {
		return err
	}
	return nil
}

func (p *tcpProber) Probe(ctx context.Context, raw json.RawMessage, timeout time.Duration, opts Options) Result {
	var cfg tcpConfig
	if err := UnmarshalConfig(raw, &cfg); err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}
	if err := p.ValidateConfig(raw); err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}

	host := strings.Trim(strings.TrimSpace(cfg.Host), "[]")
	maxRead := cfg.MaxReadBytes
	if maxRead <= 0 {
		maxRead = defaultTCPMaxReadBytes
	}
	if maxRead > maxTCPMaxReadBytes {
		maxRead = maxTCPMaxReadBytes
	}

	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if err := ValidateTargetHost(probeCtx, host, opts); err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}

	addr := FormatHostPort(host, cfg.Port)
	start := time.Now()
	conn, err := safeDialContext(opts)(probeCtx, "tcp", addr)
	tcpDur := time.Since(start)
	if err != nil {
		return Result{
			OK:        false,
			LatencyMS: RoundMS(tcpDur),
			Timing: map[string]float64{
				"tcp_ms":   RoundMS(tcpDur),
				"total_ms": RoundMS(tcpDur),
			},
			Meta: map[string]any{
				"host": host,
				"port": cfg.Port,
			},
			ErrorMsg: TruncateString(err.Error(), 512),
		}
	}
	defer conn.Close()

	if dl, ok := probeCtx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(timeout))
	}

	meta := map[string]any{
		"host": host,
		"port": cfg.Port,
	}

	if cfg.Send != "" {
		payload, err := DecodePayload(cfg.Send)
		if err != nil {
			total := time.Since(start)
			return Result{
				OK:        false,
				LatencyMS: RoundMS(total),
				Timing:    map[string]float64{"tcp_ms": RoundMS(tcpDur), "total_ms": RoundMS(total)},
				Meta:      meta,
				ErrorMsg:  fmt.Sprintf("invalid send payload: %v", err),
			}
		}
		n, err := conn.Write(payload)
		meta["bytes_sent"] = n
		if err != nil {
			total := time.Since(start)
			return Result{
				OK:        false,
				LatencyMS: RoundMS(total),
				Timing:    map[string]float64{"tcp_ms": RoundMS(tcpDur), "total_ms": RoundMS(total)},
				Meta:      meta,
				ErrorMsg:  fmt.Sprintf("tcp write failed: %s", TruncateString(err.Error(), 400)),
			}
		}
	}

	if cfg.Expect != "" {
		buf := make([]byte, 0, min(maxRead, 4096))
		tmp := make([]byte, 4096)
		var readErr error
		matched := false
		for len(buf) < maxRead {
			remaining := maxRead - len(buf)
			chunk := tmp
			if remaining < len(chunk) {
				chunk = tmp[:remaining]
			}
			n, err := conn.Read(chunk)
			if n > 0 {
				buf = append(buf, chunk[:n]...)
				ok, matchErr := MatchExpect(buf, cfg.Expect)
				if matchErr != nil {
					total := time.Since(start)
					return Result{
						OK:        false,
						LatencyMS: RoundMS(total),
						Timing:    map[string]float64{"tcp_ms": RoundMS(tcpDur), "total_ms": RoundMS(total)},
						Meta:      meta,
						ErrorMsg:  matchErr.Error(),
					}
				}
				if ok {
					matched = true
					break
				}
			}
			if err != nil {
				if !errors.Is(err, io.EOF) {
					readErr = err
				}
				break
			}
		}
		meta["bytes_read"] = len(buf)
		meta["response_preview"] = formatPreview(buf, strings.HasPrefix(cfg.Expect, "hex:"), 512)
		total := time.Since(start)
		timing := map[string]float64{
			"tcp_ms":   RoundMS(tcpDur),
			"total_ms": RoundMS(total),
		}
		if !matched {
			errMsg := fmt.Sprintf("tcp response did not match expect %q", TruncateString(cfg.Expect, 128))
			if readErr != nil && len(buf) == 0 {
				errMsg = fmt.Sprintf("tcp read failed: %s", TruncateString(readErr.Error(), 400))
			} else if readErr != nil {
				errMsg = fmt.Sprintf("%s (read error: %s)", errMsg, TruncateString(readErr.Error(), 200))
			}
			return Result{
				OK:        false,
				LatencyMS: RoundMS(total),
				Timing:    timing,
				Meta:      meta,
				ErrorMsg:  errMsg,
			}
		}
		return Result{
			OK:        true,
			LatencyMS: RoundMS(total),
			Timing:    timing,
			Meta:      meta,
		}
	}

	total := time.Since(start)
	return Result{
		OK:        true,
		LatencyMS: RoundMS(total),
		Timing: map[string]float64{
			"tcp_ms":   RoundMS(tcpDur),
			"total_ms": RoundMS(total),
		},
		Meta: meta,
	}
}
