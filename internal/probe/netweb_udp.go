package probe

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"anbo-alert/internal/domain"
)

type udpConfig struct {
	Host        string `json:"host"`
	Port        int    `json:"port"`
	Send        string `json:"send"`
	Expect      string `json:"expect"`
	ExpectReply *bool  `json:"expect_reply"`
}

type udpProber struct{}

func (p *udpProber) Type() domain.MonitorType { return domain.TypeUDP }

func (p *udpProber) ValidateConfig(raw json.RawMessage) error {
	var cfg udpConfig
	if err := UnmarshalConfig(raw, &cfg); err != nil {
		return err
	}
	if strings.TrimSpace(cfg.Host) == "" {
		return errors.New("host is required")
	}
	if cfg.Port < 1 || cfg.Port > 65535 {
		return errors.New("port must be between 1 and 65535")
	}
	if _, err := DecodePayload(cfg.Send); err != nil {
		return fmt.Errorf("invalid send payload: %w", err)
	}
	if err := validateExpectSyntax(cfg.Expect); err != nil {
		return err
	}
	return nil
}

func (p *udpProber) Probe(ctx context.Context, raw json.RawMessage, timeout time.Duration, opts Options) Result {
	var cfg udpConfig
	if err := UnmarshalConfig(raw, &cfg); err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}
	if err := p.ValidateConfig(raw); err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}

	host := strings.Trim(strings.TrimSpace(cfg.Host), "[]")
	expectReply := cfg.Expect != ""
	if cfg.ExpectReply != nil {
		expectReply = *cfg.ExpectReply
	}

	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if err := ValidateTargetHost(probeCtx, host, opts); err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}

	payload, err := DecodePayload(cfg.Send)
	if err != nil {
		return Result{OK: false, ErrorMsg: fmt.Sprintf("invalid send payload: %v", err)}
	}

	addr := FormatHostPort(host, cfg.Port)
	start := time.Now()
	conn, err := safeDialContext(opts)(probeCtx, "udp", addr)
	if err != nil {
		total := time.Since(start)
		return Result{
			OK:        false,
			LatencyMS: RoundMS(total),
			Timing:    map[string]float64{"total_ms": RoundMS(total)},
			Meta: map[string]any{
				"host":         host,
				"port":         cfg.Port,
				"expect_reply": expectReply,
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
		"host":         host,
		"port":         cfg.Port,
		"expect_reply": expectReply,
	}

	if len(payload) > 0 {
		n, err := conn.Write(payload)
		meta["bytes_sent"] = n
		if err != nil {
			total := time.Since(start)
			return Result{
				OK:        false,
				LatencyMS: RoundMS(total),
				Timing:    map[string]float64{"total_ms": RoundMS(total)},
				Meta:      meta,
				ErrorMsg:  fmt.Sprintf("udp write failed: %s", TruncateString(err.Error(), 400)),
			}
		}
	} else {
		meta["bytes_sent"] = 0
	}

	if !expectReply {
		total := time.Since(start)
		meta["note"] = "datagram sent (no reply expected)"
		return Result{
			OK:        true,
			LatencyMS: RoundMS(total),
			Timing:    map[string]float64{"total_ms": RoundMS(total)},
			Meta:      meta,
		}
	}

	buf := make([]byte, 65535)
	n, err := conn.Read(buf)
	total := time.Since(start)
	timing := map[string]float64{"total_ms": RoundMS(total)}
	if err != nil {
		return Result{
			OK:        false,
			LatencyMS: RoundMS(total),
			Timing:    timing,
			Meta:      meta,
			ErrorMsg:  fmt.Sprintf("udp read failed: %s", TruncateString(err.Error(), 400)),
		}
	}

	reply := buf[:n]
	meta["bytes_read"] = n
	meta["response_preview"] = formatPreview(reply, strings.HasPrefix(cfg.Expect, "hex:"), 512)

	if cfg.Expect != "" {
		ok, err := MatchExpect(reply, cfg.Expect)
		if err != nil {
			return Result{
				OK:        false,
				LatencyMS: RoundMS(total),
				Timing:    timing,
				Meta:      meta,
				ErrorMsg:  err.Error(),
			}
		}
		if !ok {
			return Result{
				OK:        false,
				LatencyMS: RoundMS(total),
				Timing:    timing,
				Meta:      meta,
				ErrorMsg:  fmt.Sprintf("udp reply did not match expect %q", TruncateString(cfg.Expect, 128)),
			}
		}
	}

	return Result{
		OK:        true,
		LatencyMS: RoundMS(total),
		Timing:    timing,
		Meta:      meta,
	}
}
