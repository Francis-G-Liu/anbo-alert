package scheduler

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"anbo-alert/internal/domain"
	"anbo-alert/internal/events"
	"anbo-alert/internal/probe"
)

// Store defines the narrow persistence contract required by Scheduler.
type Store interface {
	ListEnabledMonitors(ctx context.Context) ([]domain.Monitor, error)
	GetMonitorByID(ctx context.Context, id string) (*domain.Monitor, error)
	RecordCheckResult(ctx context.Context, res *domain.CheckResult, m *domain.Monitor) error
	ListEnabledMaintenanceWindows(ctx context.Context) ([]domain.MaintenanceWindow, error)
	OpenIncident(ctx context.Context, inc *domain.Incident) error
	GetOpenIncidentByMonitor(ctx context.Context, monitorID string) (*domain.Incident, error)
	UpdateIncidentError(ctx context.Context, id, lastError, summary string, now time.Time) error
	ResolveIncident(ctx context.Context, id string, resolvedAt time.Time) (*domain.Incident, error)
	ListOpenIncidents(ctx context.Context) ([]domain.Incident, error)
	RecomputeNodeStatus(ctx context.Context, nodeID string) (*domain.Node, error)
	ComputeRollupsSince(ctx context.Context, since time.Time) error
	CleanupOldRecords(ctx context.Context, rawDays, hourlyDays, dailyDays int, now time.Time) error
}

// AlertEmitter receives transition events and periodic open-incident ticks.
type AlertEmitter interface {
	OnAlertEvent(ctx context.Context, monitor *domain.Monitor, incident *domain.Incident, eventType domain.AlertEventType, res probe.Result, summary string, now time.Time)
	OnOpenIncidentsTick(ctx context.Context, openIncidents []domain.Incident, now time.Time)
}

// MaintenanceChecker allows overriding maintenance-window evaluation.
type MaintenanceChecker interface {
	IsInMaintenance(ctx context.Context, m *domain.Monitor, now time.Time) bool
}

// Config configures Scheduler concurrency, loop cadences, and retention settings.
type Config struct {
	MaxConcurrency      int
	TickInterval        time.Duration
	HeartbeatTick       time.Duration
	EscalationTick      time.Duration
	CleanupInterval     time.Duration
	MaintenanceRefresh  time.Duration
	StartupJitterMax    time.Duration
	RawRetentionDays    int
	HourlyRetentionDays int
	DailyRetentionDays  int
	Logger              *slog.Logger
	MaintenanceChecker  MaintenanceChecker
}

func (c Config) withDefaults() Config {
	if c.MaxConcurrency <= 0 {
		c.MaxConcurrency = 64
	}
	if c.TickInterval <= 0 {
		c.TickInterval = time.Second
	}
	if c.HeartbeatTick <= 0 {
		c.HeartbeatTick = 5 * time.Second
	}
	if c.EscalationTick <= 0 {
		c.EscalationTick = 30 * time.Second
	}
	if c.CleanupInterval <= 0 {
		c.CleanupInterval = 30 * time.Minute
	}
	if c.MaintenanceRefresh <= 0 {
		c.MaintenanceRefresh = 30 * time.Second
	}
	if c.StartupJitterMax <= 0 {
		c.StartupJitterMax = 5 * time.Second
	}
	if c.RawRetentionDays <= 0 {
		c.RawRetentionDays = 30
	}
	if c.HourlyRetentionDays <= 0 {
		c.HourlyRetentionDays = 90
	}
	if c.DailyRetentionDays <= 0 {
		c.DailyRetentionDays = 365
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
	return c
}

type probeJob struct {
	monitorID string
}

// Scheduler executes active probes with a bounded worker pool, monitors passive
// heartbeat deadlines, drives incident/alert lifecycles, manages rollups and
// retention cleanup, and broadcasts real-time SSE events.
type Scheduler struct {
	store    Store
	registry *probe.Registry
	hub      *events.Hub
	emitter  AlertEmitter
	cfg      Config

	mu          sync.RWMutex
	monitors    map[string]domain.Monitor
	nextRun     map[string]time.Time
	inFlight    map[string]bool
	maintenance []domain.MaintenanceWindow
	lastRollup  time.Time

	applyMu       sync.Mutex // serializes per-monitor state transitions across workers, RunNow, and Heartbeat
	monitorLocks  map[string]*sync.Mutex
	activeWorkers atomic.Int64

	jobs     chan probeJob
	reloadCh chan struct{}

	startMu sync.Mutex
	started bool
	stopped bool
	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup
}

// New constructs a Scheduler. Use Start to launch background loops and workers.
func New(st Store, registry *probe.Registry, hub *events.Hub, emitter AlertEmitter, cfg Config) *Scheduler {
	cfg = cfg.withDefaults()
	queueCap := cfg.MaxConcurrency * 4
	if queueCap < 64 {
		queueCap = 64
	}
	return &Scheduler{
		store:        st,
		registry:     registry,
		hub:          hub,
		emitter:      emitter,
		cfg:          cfg,
		monitors:     make(map[string]domain.Monitor),
		nextRun:      make(map[string]time.Time),
		inFlight:     make(map[string]bool),
		monitorLocks: make(map[string]*sync.Mutex),
		jobs:         make(chan probeJob, queueCap),
		reloadCh:     make(chan struct{}, 1),
	}
}

// Start loads initial state and launches the worker pool and periodic background loops.
func (s *Scheduler) Start(ctx context.Context) error {
	if s.store == nil {
		return errors.New("scheduler: store is required")
	}
	if s.registry == nil {
		return errors.New("scheduler: probe registry is required")
	}

	s.startMu.Lock()
	defer s.startMu.Unlock()
	if s.started {
		return errors.New("scheduler: already started")
	}

	if ctx == nil {
		ctx = context.Background()
	}
	s.ctx, s.cancel = context.WithCancel(ctx)
	s.started = true
	s.stopped = false

	now := time.Now().UTC()
	s.lastRollup = now.Add(-24 * time.Hour)

	if err := s.reload(s.ctx, now, true); err != nil {
		s.cfg.Logger.Error("scheduler initial reload failed", "err", err)
	}

	for i := 0; i < s.cfg.MaxConcurrency; i++ {
		s.wg.Add(1)
		go s.worker()
	}

	s.wg.Add(4)
	go s.scheduleLoop()
	go s.heartbeatLoop()
	go s.escalationLoop()
	go s.cleanupLoop()

	s.cfg.Logger.Info("scheduler started",
		"max_concurrency", s.cfg.MaxConcurrency,
		"tick_interval", s.cfg.TickInterval,
		"heartbeat_tick", s.cfg.HeartbeatTick,
		"escalation_tick", s.cfg.EscalationTick,
		"cleanup_interval", s.cfg.CleanupInterval,
	)
	return nil
}

// Stop stops scheduling new jobs and waits cleanly for in-flight probes and loops.
func (s *Scheduler) Stop() {
	s.startMu.Lock()
	if !s.started || s.stopped {
		s.startMu.Unlock()
		return
	}
	s.stopped = true
	cancel := s.cancel
	s.startMu.Unlock()

	cancel()
	s.wg.Wait()
	s.cfg.Logger.Info("scheduler stopped")
}

// NotifyReload signals the scheduler loop to reload monitors and maintenance windows.
// It never blocks callers.
func (s *Scheduler) NotifyReload() {
	select {
	case s.reloadCh <- struct{}{}:
	default:
	}
}

// QueueDepth returns the number of jobs currently buffered in the worker queue.
func (s *Scheduler) QueueDepth() int {
	return len(s.jobs)
}

// ActiveWorkers returns the number of probes currently executing (including RunNow).
func (s *Scheduler) ActiveWorkers() int {
	return int(s.activeWorkers.Load())
}

// RunNow executes an immediate check for the specified monitor, persists the result,
// updates anti-flap state and incidents, and publishes SSE events.
func (s *Scheduler) RunNow(ctx context.Context, monitorID string) (*domain.CheckResult, error) {
	if s.store == nil || s.registry == nil {
		return nil, errors.New("scheduler: not initialized")
	}
	m, err := s.store.GetMonitorByID(ctx, monitorID)
	if err != nil {
		return nil, err
	}
	if m.Type == domain.TypeHeartbeat {
		return nil, fmt.Errorf("%w: heartbeat monitors are passive and cannot be actively probed", domain.ErrInvalidInput)
	}

	s.activeWorkers.Add(1)
	defer s.activeWorkers.Add(-1)

	timeout := time.Duration(m.TimeoutMS) * time.Millisecond
	res := s.registry.Run(ctx, m.Type, m.Config, timeout)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	now := time.Now().UTC()
	// Re-read monitor under per-monitor lock before applying transition.
	return s.applyMonitorResult(context.WithoutCancel(ctx), m.ID, res, now, false)
}

// RecordHeartbeat records a passive heartbeat check-in and applies state transitions.
func (s *Scheduler) RecordHeartbeat(ctx context.Context, monitor *domain.Monitor, status domain.MonitorStatus, latencyMS float64, msg string, now time.Time) (*domain.CheckResult, error) {
	if monitor == nil {
		return nil, fmt.Errorf("%w: monitor is required", domain.ErrInvalidInput)
	}
	if monitor.Type != domain.TypeHeartbeat {
		return nil, fmt.Errorf("%w: monitor %s is type %q, not heartbeat", domain.ErrInvalidInput, monitor.ID, monitor.Type)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	res := probe.Result{
		LatencyMS: latencyMS,
		Meta:      map[string]any{"source": "heartbeat"},
	}
	switch status {
	case "", domain.StatusUp:
		res.OK = true
		res.ErrorMsg = msg
	case domain.StatusDegraded:
		res.OK = true
		res.Degraded = true
		res.ErrorMsg = msg
	case domain.StatusDown:
		res.OK = false
		if msg == "" {
			msg = "heartbeat reported down"
		}
		res.ErrorMsg = msg
	default:
		return nil, fmt.Errorf("%w: invalid heartbeat status %q", domain.ErrInvalidInput, status)
	}

	return s.applyMonitorResult(ctx, monitor.ID, res, now, false)
}

func (s *Scheduler) worker() {
	defer s.wg.Done()
	for {
		select {
		case <-s.ctx.Done():
			return
		case job := <-s.jobs:
			s.runJob(job)
		}
	}
}

func (s *Scheduler) runJob(job probeJob) {
	s.activeWorkers.Add(1)
	defer func() {
		s.activeWorkers.Add(-1)
		s.mu.Lock()
		delete(s.inFlight, job.monitorID)
		s.mu.Unlock()
	}()

	m, err := s.store.GetMonitorByID(s.ctx, job.monitorID)
	if err != nil {
		if !errors.Is(err, domain.ErrNotFound) && s.ctx.Err() == nil {
			s.cfg.Logger.Warn("scheduler failed to load monitor", "monitor_id", job.monitorID, "err", err)
		}
		return
	}
	if !m.Enabled || m.Status == domain.StatusPaused || m.Type == domain.TypeHeartbeat {
		s.mu.Lock()
		delete(s.monitors, job.monitorID)
		delete(s.nextRun, job.monitorID)
		s.mu.Unlock()
		return
	}

	timeout := time.Duration(m.TimeoutMS) * time.Millisecond
	res := s.registry.Run(s.ctx, m.Type, m.Config, timeout)
	// Skip recording a synthetic failure caused purely by graceful shutdown.
	if s.ctx.Err() != nil {
		return
	}

	now := time.Now().UTC()
	persistCtx, cancel := context.WithTimeout(context.WithoutCancel(s.ctx), 10*time.Second)
	defer cancel()

	if _, err := s.applyMonitorResult(persistCtx, m.ID, res, now, false); err != nil {
		s.cfg.Logger.Error("scheduler failed to apply check result", "monitor_id", m.ID, "err", err)
	}
}

func (s *Scheduler) applyMonitorResult(ctx context.Context, monitorID string, res probe.Result, now time.Time, forceImmediateDown bool) (*domain.CheckResult, error) {
	lock := s.getMonitorLock(monitorID)
	lock.Lock()
	defer lock.Unlock()

	m, err := s.store.GetMonitorByID(ctx, monitorID)
	if err != nil {
		return nil, err
	}

	prevStatus := m.Status
	if forceImmediateDown && (!IsHeartbeatOverdue(m, now) || prevStatus == domain.StatusDown) {
		return nil, nil
	}
	inMaint := s.isInMaintenance(ctx, m, now)

	evalMon := *m
	if forceImmediateDown {
		// Grace period for heartbeat monitors already acts as anti-flap buffer.
		evalMon.MaxRetries = 1
	}

	tr := EvaluateTransition(&evalMon, res, inMaint, now)
	nextInterval := NextInterval(m, tr.NewStatus, tr.ConsecutiveFails)

	updated := *m
	updated.Status = tr.NewStatus
	updated.ConsecutiveFails = tr.ConsecutiveFails
	updated.ConsecutiveOK = tr.ConsecutiveOK
	updated.LastCheckAt = &now
	updated.LastLatencyMS = res.LatencyMS
	updated.LastStatusCode = res.StatusCode
	if res.OK {
		updated.LastError = res.ErrorMsg
	} else {
		updated.LastError = errText(res.ErrorMsg)
	}
	if res.TLSExpiresAt != nil {
		tCopy := *res.TLSExpiresAt
		updated.TLSExpiresAt = &tCopy
	}
	if res.TLSDaysLeft != nil {
		dCopy := *res.TLSDaysLeft
		updated.TLSDaysLeft = &dCopy
	}
	if tr.ShouldEmitTLSWarn {
		tCopy := now
		updated.LastTLSWarnSentAt = &tCopy
	}
	if updated.Enabled && updated.Status != domain.StatusPaused && updated.Type != domain.TypeHeartbeat {
		nextAt := now.Add(nextInterval)
		updated.NextRunAt = &nextAt
	} else {
		updated.NextRunAt = nil
	}
	updated.UpdatedAt = now

	checkRec := &domain.CheckResult{
		MonitorID:  updated.ID,
		Status:     tr.NewStatus,
		LatencyMS:  res.LatencyMS,
		StatusCode: res.StatusCode,
		Timing:     res.Timing,
		Meta:       res.Meta,
		ErrorMsg:   res.ErrorMsg,
		CheckedAt:  now,
	}
	if !res.OK && checkRec.ErrorMsg == "" {
		checkRec.ErrorMsg = "probe failed"
	}
	if m.Status == domain.StatusPaused || !m.Enabled {
		// Manual RunNow on paused monitor: record raw check outcome without altering paused state.
		if res.OK {
			checkRec.Status = domain.StatusUp
			if res.Degraded {
				checkRec.Status = domain.StatusDegraded
			}
		} else {
			checkRec.Status = domain.StatusDown
		}
	}

	if err := s.store.RecordCheckResult(ctx, checkRec, &updated); err != nil {
		return nil, fmt.Errorf("record check result: %w", err)
	}

	// Sync in-memory schedule snapshot.
	s.mu.Lock()
	if updated.Enabled && updated.Status != domain.StatusPaused {
		s.monitors[updated.ID] = updated
		if updated.Type != domain.TypeHeartbeat && updated.NextRunAt != nil {
			s.nextRun[updated.ID] = *updated.NextRunAt
		} else {
			delete(s.nextRun, updated.ID)
		}
	} else {
		delete(s.monitors, updated.ID)
		delete(s.nextRun, updated.ID)
	}
	s.mu.Unlock()

	s.publishChecked(updated, checkRec)
	if prevStatus != tr.NewStatus {
		s.publishStatusChanged(updated, prevStatus, tr.Summary, now)
	}

	// Update node derived status when a monitor's status changes.
	if updated.NodeID != "" && prevStatus != tr.NewStatus {
		if node, err := s.store.RecomputeNodeStatus(ctx, updated.NodeID); err != nil {
			s.cfg.Logger.Warn("scheduler failed to recompute node status", "node_id", updated.NodeID, "err", err)
		} else if node != nil {
			s.publishNodeUpdated(*node)
		}
	}

	// Handle incident lifecycle and alert emission.
	if updated.Enabled && updated.Status != domain.StatusPaused {
		s.handleIncidentAndAlerts(ctx, &updated, prevStatus, tr, res, now)
	}

	return checkRec, nil
}

func (s *Scheduler) handleIncidentAndAlerts(
	ctx context.Context,
	m *domain.Monitor,
	prevStatus domain.MonitorStatus,
	tr Transition,
	res probe.Result,
	now time.Time,
) {
	openInc, err := s.store.GetOpenIncidentByMonitor(ctx, m.ID)
	if err != nil && !errors.Is(err, domain.ErrNotFound) {
		s.cfg.Logger.Warn("scheduler failed to lookup open incident", "monitor_id", m.ID, "err", err)
	}

	switch {
	case tr.ShouldOpenIncident:
		if openInc == nil {
			inc := &domain.Incident{
				ID:          uuid.NewString(),
				OwnerID:     m.OwnerID,
				MonitorID:   m.ID,
				NodeID:      m.NodeID,
				MonitorName: m.Name,
				Severity:    "critical",
				State:       domain.IncidentOpen,
				StartedAt:   now,
				Summary:     tr.Summary,
				LastError:   errText(res.ErrorMsg),
				CreatedAt:   now,
				UpdatedAt:   now,
			}
			if err := s.store.OpenIncident(ctx, inc); err != nil {
				s.cfg.Logger.Error("scheduler failed to open incident", "monitor_id", m.ID, "err", err)
			} else {
				openInc = inc
				s.publishIncidentUpdated(*inc, m.GroupID)
			}
		} else {
			if err := s.store.UpdateIncidentError(ctx, openInc.ID, errText(res.ErrorMsg), tr.Summary, now); err != nil {
				s.cfg.Logger.Warn("scheduler failed to update open incident", "incident_id", openInc.ID, "err", err)
			}
		}
		if s.emitter != nil {
			evType := tr.EventType
			if evType == "" {
				evType = domain.EventDown
			}
			s.emitter.OnAlertEvent(ctx, m, openInc, evType, res, tr.Summary, now)
		}

	case tr.NewStatus == domain.StatusDown && openInc != nil:
		if err := s.store.UpdateIncidentError(ctx, openInc.ID, errText(res.ErrorMsg), tr.Summary, now); err != nil {
			s.cfg.Logger.Warn("scheduler failed to update open incident error", "incident_id", openInc.ID, "err", err)
		}

	case tr.ShouldResolveIncident || (prevStatus == domain.StatusMaintenance && (tr.NewStatus == domain.StatusUp || tr.NewStatus == domain.StatusDegraded) && openInc != nil):
		var resolved *domain.Incident
		if openInc != nil {
			resInc, err := s.store.ResolveIncident(ctx, openInc.ID, now)
			if err != nil {
				s.cfg.Logger.Error("scheduler failed to resolve incident", "incident_id", openInc.ID, "err", err)
			} else {
				resolved = resInc
				if resolved != nil {
					s.publishIncidentUpdated(*resolved, m.GroupID)
				}
			}
		}
		if s.emitter != nil {
			s.emitter.OnAlertEvent(ctx, m, resolved, domain.EventRecovered, res, tr.Summary, now)
			if tr.ShouldEmitTLSWarn {
				s.emitter.OnAlertEvent(ctx, m, nil, domain.EventTLSExpiring, res, tr.Summary, now)
			}
		}

	default:
		if s.emitter != nil {
			if tr.ShouldEmitTLSWarn {
				s.emitter.OnAlertEvent(ctx, m, openInc, domain.EventTLSExpiring, res, tr.Summary, now)
			} else if tr.ShouldEmitDegraded {
				s.emitter.OnAlertEvent(ctx, m, openInc, domain.EventDegraded, res, tr.Summary, now)
			}
		}
	}
}

func (s *Scheduler) scheduleLoop() {
	defer s.wg.Done()
	ticker := time.NewTicker(s.cfg.TickInterval)
	defer ticker.Stop()

	maintTicker := time.NewTicker(s.cfg.MaintenanceRefresh)
	defer maintTicker.Stop()

	for {
		select {
		case <-s.ctx.Done():
			return
		case <-s.reloadCh:
			if err := s.reload(s.ctx, time.Now().UTC(), false); err != nil && s.ctx.Err() == nil {
				s.cfg.Logger.Warn("scheduler reload failed", "err", err)
			}
		case <-maintTicker.C:
			s.refreshMaintenance(s.ctx)
		case tickNow := <-ticker.C:
			s.dispatchDue(tickNow.UTC())
		}
	}
}

func (s *Scheduler) dispatchDue(now time.Time) {
	var due []string

	s.mu.Lock()
	for id, nextAt := range s.nextRun {
		if s.inFlight[id] {
			continue
		}
		m, ok := s.monitors[id]
		if !ok || !m.Enabled || m.Status == domain.StatusPaused || m.Type == domain.TypeHeartbeat {
			delete(s.nextRun, id)
			continue
		}
		if !nextAt.After(now) {
			due = append(due, id)
		}
	}
	for _, id := range due {
		s.inFlight[id] = true
		select {
		case s.jobs <- probeJob{monitorID: id}:
		default:
			// Queue saturated: release inFlight so the next tick retries promptly.
			delete(s.inFlight, id)
			s.cfg.Logger.Warn("scheduler probe queue saturated, deferring monitor", "monitor_id", id)
		}
	}
	s.mu.Unlock()
}

func (s *Scheduler) heartbeatLoop() {
	defer s.wg.Done()
	ticker := time.NewTicker(s.cfg.HeartbeatTick)
	defer ticker.Stop()

	for {
		select {
		case <-s.ctx.Done():
			return
		case tickNow := <-ticker.C:
			s.scanOverdueHeartbeats(s.ctx, tickNow.UTC())
		}
	}
}

func (s *Scheduler) scanOverdueHeartbeats(ctx context.Context, now time.Time) {
	s.mu.RLock()
	var candidates []domain.Monitor
	for _, m := range s.monitors {
		if m.Type == domain.TypeHeartbeat && m.Enabled && m.Status != domain.StatusPaused && m.Status != domain.StatusDown {
			if IsHeartbeatOverdue(&m, now) {
				candidates = append(candidates, m)
			}
		}
	}
	s.mu.RUnlock()

	for _, c := range candidates {
		if ctx.Err() != nil {
			return
		}
		interval := c.IntervalSec
		if interval <= 0 {
			interval = 60
		}
		grace := c.GracePeriodSec
		if grace < 0 {
			grace = 0
		}
		res := probe.Result{
			OK:       false,
			ErrorMsg: fmt.Sprintf("heartbeat missed (expected every %ds + %ds grace)", interval, grace),
			Meta: map[string]any{
				"source":           "heartbeat",
				"heartbeat_missed": true,
			},
		}
		if _, err := s.applyMonitorResult(ctx, c.ID, res, now, true); err != nil {
			s.cfg.Logger.Warn("scheduler heartbeat overdue update failed", "monitor_id", c.ID, "err", err)
		}
	}
}

func (s *Scheduler) escalationLoop() {
	defer s.wg.Done()
	ticker := time.NewTicker(s.cfg.EscalationTick)
	defer ticker.Stop()

	for {
		select {
		case <-s.ctx.Done():
			return
		case tickNow := <-ticker.C:
			if s.emitter == nil {
				continue
			}
			open, err := s.store.ListOpenIncidents(s.ctx)
			if err != nil {
				if s.ctx.Err() == nil {
					s.cfg.Logger.Warn("scheduler failed to list open incidents", "err", err)
				}
				continue
			}
			if len(open) > 0 {
				s.emitter.OnOpenIncidentsTick(s.ctx, open, tickNow.UTC())
			}
		}
	}
}

func (s *Scheduler) cleanupLoop() {
	defer s.wg.Done()
	ticker := time.NewTicker(s.cfg.CleanupInterval)
	defer ticker.Stop()

	// Run an initial rollup pass shortly after startup without blocking startup.
	timer := time.NewTimer(15 * time.Second)
	defer timer.Stop()

	for {
		select {
		case <-s.ctx.Done():
			return
		case <-timer.C:
			s.runRollupAndCleanup(s.ctx, time.Now().UTC())
		case tickNow := <-ticker.C:
			s.runRollupAndCleanup(s.ctx, tickNow.UTC())
		}
	}
}

func (s *Scheduler) runRollupAndCleanup(ctx context.Context, now time.Time) {
	s.mu.RLock()
	since := s.lastRollup.Add(-2 * time.Hour)
	s.mu.RUnlock()

	if err := s.store.ComputeRollupsSince(ctx, since); err != nil {
		if ctx.Err() == nil {
			s.cfg.Logger.Warn("scheduler rollup computation failed", "err", err)
		}
	} else {
		s.mu.Lock()
		s.lastRollup = now
		s.mu.Unlock()
	}

	if err := s.store.CleanupOldRecords(
		ctx,
		s.cfg.RawRetentionDays,
		s.cfg.HourlyRetentionDays,
		s.cfg.DailyRetentionDays,
		now,
	); err != nil && ctx.Err() == nil {
		s.cfg.Logger.Warn("scheduler retention cleanup failed", "err", err)
	}
}

func (s *Scheduler) reload(ctx context.Context, now time.Time, initial bool) error {
	monitors, err := s.store.ListEnabledMonitors(ctx)
	if err != nil {
		return err
	}
	windows, winErr := s.store.ListEnabledMaintenanceWindows(ctx)
	if winErr != nil {
		s.cfg.Logger.Warn("scheduler failed to load maintenance windows", "err", winErr)
	}

	seen := make(map[string]struct{}, len(monitors))

	s.mu.Lock()
	if winErr == nil {
		s.maintenance = windows
	}
	for _, m := range monitors {
		if !m.Enabled || m.Status == domain.StatusPaused {
			continue
		}
		seen[m.ID] = struct{}{}
		_, existed := s.monitors[m.ID]
		s.monitors[m.ID] = m

		if m.Type == domain.TypeHeartbeat {
			delete(s.nextRun, m.ID)
			continue
		}

		interval := time.Duration(m.IntervalSec) * time.Second
		if interval <= 0 {
			interval = 60 * time.Second
		}

		if initial || !existed {
			if m.NextRunAt != nil && m.NextRunAt.After(now) {
				s.nextRun[m.ID] = *m.NextRunAt
			} else {
				s.nextRun[m.ID] = now.Add(s.jitter(interval))
			}
			continue
		}

		// Clamp remaining wait if the monitor's interval was shortened.
		if curNext, ok := s.nextRun[m.ID]; !ok || curNext.After(now.Add(interval)) {
			s.nextRun[m.ID] = now.Add(interval)
		}
	}

	for id := range s.monitors {
		if _, ok := seen[id]; !ok {
			delete(s.monitors, id)
			delete(s.nextRun, id)
		}
	}
	s.mu.Unlock()
	return nil
}

func (s *Scheduler) refreshMaintenance(ctx context.Context) {
	if s.cfg.MaintenanceChecker != nil {
		return
	}
	windows, err := s.store.ListEnabledMaintenanceWindows(ctx)
	if err != nil {
		if ctx.Err() == nil {
			s.cfg.Logger.Warn("scheduler failed to refresh maintenance windows", "err", err)
		}
		return
	}
	s.mu.Lock()
	s.maintenance = windows
	s.mu.Unlock()
}

func (s *Scheduler) isInMaintenance(ctx context.Context, m *domain.Monitor, now time.Time) bool {
	if s.cfg.MaintenanceChecker != nil {
		return s.cfg.MaintenanceChecker.IsInMaintenance(ctx, m, now)
	}
	s.mu.RLock()
	windows := s.maintenance
	s.mu.RUnlock()
	return IsMonitorInMaintenance(windows, m, now)
}

func (s *Scheduler) jitter(interval time.Duration) time.Duration {
	maxJitter := s.cfg.StartupJitterMax
	if quarter := interval / 4; quarter < maxJitter {
		maxJitter = quarter
	}
	if maxJitter <= 0 {
		return 0
	}
	return time.Duration(rand.Int64N(int64(maxJitter)))
}

func (s *Scheduler) getMonitorLock(monitorID string) *sync.Mutex {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	l, ok := s.monitorLocks[monitorID]
	if !ok {
		l = &sync.Mutex{}
		s.monitorLocks[monitorID] = l
	}
	return l
}

func (s *Scheduler) publishChecked(m domain.Monitor, res *domain.CheckResult) {
	if s.hub == nil || res == nil {
		return
	}
	s.hub.Publish(domain.SSEEvent{
		Type:      "monitor.checked",
		OwnerID:   m.OwnerID,
		GroupID:   m.GroupID,
		NodeID:    m.NodeID,
		MonitorID: m.ID,
		Timestamp: res.CheckedAt,
		Payload: map[string]any{
			"monitor_id":     m.ID,
			"node_id":        m.NodeID,
			"group_id":       m.GroupID,
			"name":           m.Name,
			"type":           m.Type,
			"status":         res.Status,
			"latency_ms":     res.LatencyMS,
			"status_code":    res.StatusCode,
			"error_msg":      res.ErrorMsg,
			"tls_days_left":  m.TLSDaysLeft,
			"tls_expires_at": m.TLSExpiresAt,
			"checked_at":     res.CheckedAt,
		},
	})
}

func (s *Scheduler) publishStatusChanged(m domain.Monitor, prev domain.MonitorStatus, summary string, now time.Time) {
	if s.hub == nil {
		return
	}
	s.hub.Publish(domain.SSEEvent{
		Type:      "monitor.status_changed",
		OwnerID:   m.OwnerID,
		GroupID:   m.GroupID,
		NodeID:    m.NodeID,
		MonitorID: m.ID,
		Timestamp: now,
		Payload: map[string]any{
			"monitor_id":      m.ID,
			"node_id":         m.NodeID,
			"group_id":        m.GroupID,
			"name":            m.Name,
			"type":            m.Type,
			"previous_status": prev,
			"status":          m.Status,
			"latency_ms":      m.LastLatencyMS,
			"error_msg":       m.LastError,
			"summary":         summary,
			"checked_at":      now,
		},
	})
}

func (s *Scheduler) publishIncidentUpdated(inc domain.Incident, groupID string) {
	if s.hub == nil {
		return
	}
	s.hub.Publish(domain.SSEEvent{
		Type:      "incident.updated",
		OwnerID:   inc.OwnerID,
		GroupID:   groupID,
		NodeID:    inc.NodeID,
		MonitorID: inc.MonitorID,
		Timestamp: inc.UpdatedAt,
		Payload: map[string]any{
			"id":           inc.ID,
			"monitor_id":   inc.MonitorID,
			"node_id":      inc.NodeID,
			"monitor_name": inc.MonitorName,
			"node_name":    inc.NodeName,
			"severity":     inc.Severity,
			"state":        inc.State,
			"summary":      inc.Summary,
			"last_error":   inc.LastError,
			"started_at":   inc.StartedAt,
			"resolved_at":  inc.ResolvedAt,
			"duration_sec": inc.DurationSec,
			"escalated":    inc.Escalated,
			"repeat_count": inc.RepeatCount,
		},
	})
}

func (s *Scheduler) publishNodeUpdated(node domain.Node) {
	if s.hub == nil {
		return
	}
	s.hub.Publish(domain.SSEEvent{
		Type:      "node.updated",
		OwnerID:   node.OwnerID,
		GroupID:   node.GroupID,
		NodeID:    node.ID,
		Timestamp: node.UpdatedAt,
		Payload: map[string]any{
			"id":             node.ID,
			"node_id":        node.ID,
			"group_id":       node.GroupID,
			"name":           node.Name,
			"derived_status": node.DerivedStatus,
			"monitor_count":  node.MonitorCount,
			"up_count":       node.UpCount,
			"degraded_count": node.DegradedCount,
			"down_count":     node.DownCount,
			"updated_at":     node.UpdatedAt,
		},
	})
}
