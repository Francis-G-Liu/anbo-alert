package probe

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"anbo-alert/internal/domain"
)

// Registry manages all registered protocol Probers.
type Registry struct {
	mu          sync.RWMutex
	probers     map[domain.MonitorType]Prober
	opts        Options
	icmpAvail   bool
	icmpReason  string
}

// NewRegistry creates a registry preloaded with all net/web and app/db/infra probers.
func NewRegistry(opts Options) *Registry {
	r := &Registry{
		probers: make(map[domain.MonitorType]Prober, len(domain.AllMonitorTypes)),
		opts:    opts,
	}
	for _, p := range NewNetWebProbers() {
		r.Register(p)
	}
	for _, p := range NewAppDBProbers() {
		r.Register(p)
	}
	r.Register(NewClashProber())
	avail, reason := DetectICMP()
	r.icmpAvail = avail
	r.icmpReason = reason
	return r
}

// Register adds or replaces a Prober.
func (r *Registry) Register(p Prober) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.probers[p.Type()] = p
}

// Get retrieves a Prober by MonitorType.
func (r *Registry) Get(t domain.MonitorType) (Prober, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	p, ok := r.probers[t]
	return p, ok
}

// Validate checks whether a monitor type is registered and its config is valid.
func (r *Registry) Validate(t domain.MonitorType, raw json.RawMessage) error {
	p, ok := r.Get(t)
	if !ok {
		return fmt.Errorf("%w: unsupported monitor type %q", domain.ErrInvalidInput, t)
	}
	if t == domain.TypeDocker && !r.opts.EnableDocker {
		return fmt.Errorf("%w: docker probe is disabled (set ANBO_ENABLE_DOCKER_PROBE=true)", domain.ErrProbeUnavailable)
	}
	if err := p.ValidateConfig(raw); err != nil {
		if errors.Is(err, domain.ErrInvalidInput) || errors.Is(err, domain.ErrProbeUnavailable) {
			return err
		}
		return fmt.Errorf("%w: %w", domain.ErrInvalidInput, err)
	}
	return nil
}

// Run executes the probe for the specified monitor type and config.
func (r *Registry) Run(ctx context.Context, t domain.MonitorType, raw json.RawMessage, timeout time.Duration) Result {
	p, ok := r.Get(t)
	if !ok {
		return Result{OK: false, ErrorMsg: fmt.Sprintf("unsupported monitor type %q", t)}
	}
	if t == domain.TypeDocker && !r.opts.EnableDocker {
		return Result{OK: false, ErrorMsg: "docker probe disabled by server policy (ANBO_ENABLE_DOCKER_PROBE=false)"}
	}
	return p.Probe(ctx, raw, EffectiveTimeout(timeout, r.opts.DefaultTimeout), r.opts)
}

// ICMPCapability returns the startup ICMP self-test status.
func (r *Registry) ICMPCapability() (available bool, reason string) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.icmpAvail, r.icmpReason
}

// Catalog returns metadata and runtime availability for all 22 protocols.
func (r *Registry) Catalog() []Capability {
	r.mu.RLock()
	opts, icmpAvail, icmpReason := r.opts, r.icmpAvail, r.icmpReason
	r.mu.RUnlock()
	return BuildCatalog(opts, icmpAvail, icmpReason)
}
