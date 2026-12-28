package probe

import (
	"context"
	"encoding/json"
	"net/netip"
	"time"

	"anbo-alert/internal/domain"
)

// Options holds global probe execution options injected by the runtime.
type Options struct {
	DefaultTimeout   time.Duration
	AllowPrivateIPs  bool
	BlockMetadataIPs bool
	EnableDocker     bool
}

// Result is the normalized outcome returned by every protocol Prober.
type Result struct {
	OK           bool
	Degraded     bool // true when reachable but soft threshold hit (e.g., TLS expiring or high latency)
	LatencyMS    float64
	StatusCode   int
	Timing       map[string]float64
	Meta         map[string]any
	ErrorMsg     string
	TLSExpiresAt *time.Time
	TLSDaysLeft  *int
}

// Prober executes a single protocol check against a monitor config.
type Prober interface {
	Type() domain.MonitorType
	ValidateConfig(raw json.RawMessage) error
	Probe(ctx context.Context, raw json.RawMessage, timeout time.Duration, opts Options) Result
}

// Capability reports runtime availability and requirements for a protocol.
type Capability struct {
	Type               domain.MonitorType `json:"type"`
	Category           string             `json:"category"` // web | network | rpc_mail | database | infra | passive
	Name               string             `json:"name"`
	Description        string             `json:"description"`
	DefaultPort        int                `json:"default_port,omitempty"`
	Available          bool               `json:"available"`
	UnavailableReason  string             `json:"unavailable_reason,omitempty"`
	RequiresPermission string             `json:"requires_permission,omitempty"`
	RequiresEnv        string             `json:"requires_env,omitempty"`
	ConfigSchema       map[string]any     `json:"config_schema"`
}

// IsMetadataIP returns true for cloud metadata link-local addresses (e.g., 169.254.169.254).
func IsMetadataIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	if ip.IsLinkLocalUnicast() {
		return true
	}
	if meta, err := netip.ParseAddr("169.254.169.254"); err == nil && ip == meta {
		return true
	}
	return false
}
