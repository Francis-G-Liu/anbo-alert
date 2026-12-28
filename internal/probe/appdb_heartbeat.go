package probe

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"

	"anbo-alert/internal/domain"
)

// HeartbeatConfig configures optional validation rules for passive heartbeat pushes.
type HeartbeatConfig struct {
	ExpectedPayloadContains string `json:"expected_payload_contains,omitempty"`
	MaxLatencyMS            int    `json:"max_latency_ms,omitempty"`
}

type heartbeatProber struct{}

func (p *heartbeatProber) Type() domain.MonitorType { return domain.TypeHeartbeat }

func (p *heartbeatProber) ValidateConfig(raw json.RawMessage) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil
	}
	var cfg HeartbeatConfig
	if err := json.Unmarshal(trimmed, &cfg); err != nil {
		return err
	}
	if cfg.MaxLatencyMS < 0 {
		return errors.New("max_latency_ms cannot be negative")
	}
	return nil
}

func (p *heartbeatProber) Probe(_ context.Context, raw json.RawMessage, _ time.Duration, _ Options) Result {
	if err := p.ValidateConfig(raw); err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}
	return Result{
		OK: true,
		Meta: map[string]any{
			"passive": true,
			"note":    "passive heartbeat monitor is updated by inbound push endpoint",
		},
	}
}
