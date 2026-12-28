package scheduler

import (
	"fmt"
	"strings"
	"time"

	"github.com/robfig/cron/v3"

	"anbo-alert/internal/domain"
	"anbo-alert/internal/probe"
)

// DefaultTLSWarnInterval throttles repeated TLS expiry alerts per monitor.
const DefaultTLSWarnInterval = 24 * time.Hour

// Transition describes the outcome of evaluating a probe result against a monitor.
type Transition struct {
	NewStatus             domain.MonitorStatus
	ConsecutiveFails      int
	ConsecutiveOK         int
	ShouldOpenIncident    bool
	ShouldResolveIncident bool
	ShouldEmitDegraded    bool
	ShouldEmitTLSWarn     bool
	EventType             domain.AlertEventType
	Summary               string
}

var maintenanceCronParser = cron.NewParser(
	cron.Minute | cron.Hour | cron.Dom | cron.Month | cron.Dow | cron.Descriptor,
)

// EvaluateTransition computes the anti-flap status transition for a monitor given
// a normalized probe result, whether a maintenance window is currently active,
// and the evaluation timestamp. It is pure and safe to unit test directly.
func EvaluateTransition(m *domain.Monitor, res probe.Result, inMaintenance bool, now time.Time) Transition {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if m == nil {
		return Transition{NewStatus: domain.StatusPending}
	}

	// Paused or disabled monitors skip state transitions.
	if m.Status == domain.StatusPaused || !m.Enabled {
		return Transition{
			NewStatus:        domain.StatusPaused,
			ConsecutiveFails: m.ConsecutiveFails,
			ConsecutiveOK:    m.ConsecutiveOK,
			Summary:          "monitor paused",
		}
	}

	maxRetries := m.MaxRetries
	if maxRetries <= 0 {
		maxRetries = 1
	}
	recoveryThreshold := m.RecoveryThreshold
	if recoveryThreshold <= 0 {
		recoveryThreshold = 1
	}

	// During maintenance, track counters accurately so post-maintenance status is
	// crisp, while setting status to maintenance and suppressing alert flags.
	if inMaintenance {
		t := Transition{
			NewStatus: domain.StatusMaintenance,
		}
		if res.OK {
			t.ConsecutiveOK = m.ConsecutiveOK + 1
			t.ConsecutiveFails = 0
			t.Summary = fmt.Sprintf("%s in maintenance (check ok, %.0fms)", monitorLabel(m), res.LatencyMS)
		} else {
			t.ConsecutiveFails = m.ConsecutiveFails + 1
			t.ConsecutiveOK = 0
			t.Summary = fmt.Sprintf("%s in maintenance (check failed: %s)", monitorLabel(m), errText(res.ErrorMsg))
		}
		return t
	}

	// Failure path (anti-flap before confirming down).
	if !res.OK {
		fails := m.ConsecutiveFails + 1
		isHeartbeatMissed := isHeartbeatMissedResult(res)
		t := Transition{
			ConsecutiveFails: fails,
			ConsecutiveOK:    0,
		}

		if fails >= maxRetries {
			t.NewStatus = domain.StatusDown
			if m.Status != domain.StatusDown {
				t.ShouldOpenIncident = true
				if isHeartbeatMissed {
					t.EventType = domain.EventHeartbeatMissed
					t.Summary = fmt.Sprintf("%s heartbeat missed (%s)", monitorLabel(m), errText(res.ErrorMsg))
				} else {
					t.EventType = domain.EventDown
					t.Summary = fmt.Sprintf("%s is down (%s)", monitorLabel(m), errText(res.ErrorMsg))
				}
			} else {
				t.Summary = fmt.Sprintf("%s remains down (%s)", monitorLabel(m), errText(res.ErrorMsg))
			}
			return t
		}

		// Not yet confirmed down: hold previous status (or pending if leaving maintenance).
		if m.Status == domain.StatusMaintenance || m.Status == "" {
			t.NewStatus = domain.StatusPending
		} else {
			t.NewStatus = m.Status
		}
		t.Summary = fmt.Sprintf("%s check failed (%d/%d): %s", monitorLabel(m), fails, maxRetries, errText(res.ErrorMsg))
		return t
	}

	// Success path.
	okCount := m.ConsecutiveOK + 1
	latencyWarn := m.LatencyWarnMS > 0 && res.LatencyMS >= float64(m.LatencyWarnMS)
	tlsExpiring := res.TLSDaysLeft != nil && m.TLSWarnDays > 0 && *res.TLSDaysLeft <= m.TLSWarnDays
	shouldTLSWarn := tlsExpiring && (m.LastTLSWarnSentAt == nil || now.Sub(*m.LastTLSWarnSentAt) >= DefaultTLSWarnInterval)
	isDegraded := res.Degraded || latencyWarn || tlsExpiring

	targetStatus := domain.StatusUp
	if isDegraded {
		targetStatus = domain.StatusDegraded
	}

	t := Transition{
		ConsecutiveFails: 0,
		ConsecutiveOK:    okCount,
	}

	// Recovering from down requires RecoveryThreshold consecutive OK checks.
	if m.Status == domain.StatusDown {
		if okCount < recoveryThreshold {
			t.NewStatus = domain.StatusDown
			t.Summary = fmt.Sprintf("%s recovering (%d/%d)", monitorLabel(m), okCount, recoveryThreshold)
			return t
		}
		t.NewStatus = targetStatus
		t.ShouldResolveIncident = true
		t.EventType = domain.EventRecovered
		if shouldTLSWarn {
			t.ShouldEmitTLSWarn = true
		}
		if isDegraded {
			t.Summary = fmt.Sprintf("%s recovered with warning (%s)", monitorLabel(m), degradedReason(m, res, latencyWarn, tlsExpiring))
		} else {
			t.Summary = fmt.Sprintf("%s recovered (%.0fms)", monitorLabel(m), res.LatencyMS)
		}
		return t
	}

	t.NewStatus = targetStatus
	if isDegraded {
		if shouldTLSWarn {
			t.ShouldEmitTLSWarn = true
			t.EventType = domain.EventTLSExpiring
			t.Summary = fmt.Sprintf("%s TLS certificate expires in %d day(s)", monitorLabel(m), *res.TLSDaysLeft)
		}
		if m.Status != domain.StatusDegraded {
			t.ShouldEmitDegraded = true
			if t.EventType == "" {
				t.EventType = domain.EventDegraded
			}
			if t.Summary == "" {
				t.Summary = fmt.Sprintf("%s degraded (%s)", monitorLabel(m), degradedReason(m, res, latencyWarn, tlsExpiring))
			}
		}
		if t.Summary == "" {
			t.Summary = fmt.Sprintf("%s remains degraded (%s)", monitorLabel(m), degradedReason(m, res, latencyWarn, tlsExpiring))
		}
		return t
	}

	if m.Status == domain.StatusDegraded {
		t.Summary = fmt.Sprintf("%s returned to normal (%.0fms)", monitorLabel(m), res.LatencyMS)
	} else {
		t.Summary = fmt.Sprintf("%s ok (%.0fms)", monitorLabel(m), res.LatencyMS)
	}
	return t
}

// NextInterval returns RetryIntervalSec while a monitor is failing before being
// confirmed down; otherwise it returns IntervalSec.
func NextInterval(m *domain.Monitor, newStatus domain.MonitorStatus, fails int) time.Duration {
	if m == nil {
		return 60 * time.Second
	}
	interval := m.IntervalSec
	if interval <= 0 {
		interval = 60
	}
	retry := m.RetryIntervalSec
	if retry <= 0 {
		retry = interval
	}
	if fails > 0 && newStatus != domain.StatusDown && newStatus != domain.StatusPaused && newStatus != domain.StatusMaintenance {
		return time.Duration(retry) * time.Second
	}
	return time.Duration(interval) * time.Second
}

// IsMonitorInMaintenance returns true if any enabled maintenance window matching
// the monitor's scope covers now (supports both one-time and recurring cron windows).
func IsMonitorInMaintenance(windows []domain.MaintenanceWindow, m *domain.Monitor, now time.Time) bool {
	if m == nil || len(windows) == 0 {
		return false
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	for _, w := range windows {
		if matchMaintenanceWindow(w, m, now) {
			return true
		}
	}
	return false
}

// IsHeartbeatOverdue reports whether an enabled, non-paused, non-down heartbeat
// monitor has missed its expected check-in deadline (base + interval + grace).
// For freshly created monitors without a heartbeat yet, created_at is the base.
func IsHeartbeatOverdue(m *domain.Monitor, now time.Time) bool {
	if m == nil || m.Type != domain.TypeHeartbeat || !m.Enabled || m.Status == domain.StatusPaused {
		return false
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	interval := m.IntervalSec
	if interval <= 0 {
		interval = 60
	}
	grace := m.GracePeriodSec
	if grace < 0 {
		grace = 0
	}
	base := m.CreatedAt
	if m.LastCheckAt != nil && !m.LastCheckAt.IsZero() {
		base = *m.LastCheckAt
	}
	if base.IsZero() {
		return false
	}
	deadline := base.Add(time.Duration(interval+grace) * time.Second)
	return now.After(deadline)
}

func matchMaintenanceWindow(w domain.MaintenanceWindow, m *domain.Monitor, now time.Time) bool {
	if !w.Enabled || !windowMatchesScope(w, m) {
		return false
	}

	cronExpr := strings.TrimSpace(w.CronExpr)
	if cronExpr == "" {
		if w.StartsAt.IsZero() || w.EndsAt.IsZero() {
			return false
		}
		return !now.Before(w.StartsAt) && now.Before(w.EndsAt)
	}

	if w.DurationMin <= 0 {
		return false
	}
	if !w.StartsAt.IsZero() && now.Before(w.StartsAt) {
		return false
	}
	if !w.EndsAt.IsZero() && !now.Before(w.EndsAt) {
		return false
	}

	loc := time.UTC
	if tz := strings.TrimSpace(w.Timezone); tz != "" {
		if parsedLoc, err := time.LoadLocation(tz); err == nil {
			loc = parsedLoc
		}
	}

	sched, err := maintenanceCronParser.Parse(cronExpr)
	if err != nil {
		return false
	}

	nowLocal := now.In(loc)
	dur := time.Duration(w.DurationMin) * time.Minute
	// sched.Next returns the earliest activation strictly after its argument.
	// Searching from now - dur finds any run whose [occ, occ+dur) covers now.
	occ := sched.Next(nowLocal.Add(-dur))
	return !occ.After(nowLocal) && nowLocal.Before(occ.Add(dur))
}

func windowMatchesScope(w domain.MaintenanceWindow, m *domain.Monitor) bool {
	switch w.ScopeType {
	case domain.ResourceGlobal:
		return true
	case domain.ResourceGroup:
		return m.GroupID != "" && w.ScopeID == m.GroupID
	case domain.ResourceNode:
		return m.NodeID != "" && w.ScopeID == m.NodeID
	case domain.ResourceMonitor:
		return w.ScopeID == m.ID
	default:
		return false
	}
}

func isHeartbeatMissedResult(res probe.Result) bool {
	if res.Meta != nil {
		if v, ok := res.Meta["heartbeat_missed"].(bool); ok && v {
			return true
		}
	}
	return false
}

func degradedReason(m *domain.Monitor, res probe.Result, latencyWarn, tlsExpiring bool) string {
	var reasons []string
	if tlsExpiring && res.TLSDaysLeft != nil {
		reasons = append(reasons, fmt.Sprintf("TLS expires in %dd", *res.TLSDaysLeft))
	}
	if latencyWarn {
		reasons = append(reasons, fmt.Sprintf("latency %.0fms >= %dms", res.LatencyMS, m.LatencyWarnMS))
	}
	if len(reasons) == 0 && strings.TrimSpace(res.ErrorMsg) != "" {
		reasons = append(reasons, strings.TrimSpace(res.ErrorMsg))
	}
	if len(reasons) == 0 {
		reasons = append(reasons, "soft threshold hit")
	}
	return strings.Join(reasons, ", ")
}

func errText(msg string) string {
	msg = strings.TrimSpace(msg)
	if msg == "" {
		return "probe failed"
	}
	return msg
}

func monitorLabel(m *domain.Monitor) string {
	if m == nil {
		return "monitor"
	}
	if s := strings.TrimSpace(m.Name); s != "" {
		return s
	}
	return m.ID
}
