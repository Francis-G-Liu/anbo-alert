package scheduler

import (
	"testing"
	"time"

	"anbo-alert/internal/domain"
	"anbo-alert/internal/probe"
)

func intPtr(v int) *int { return &v }

func TestEvaluateTransitionAntiFlapAndRecovery(t *testing.T) {
	now := time.Date(2026, 12, 28, 3, 0, 0, 0, time.UTC)
	m := &domain.Monitor{
		ID:                "m1",
		Name:              "API",
		Type:              domain.TypeHTTP,
		Enabled:           true,
		Status:            domain.StatusUp,
		IntervalSec:       60,
		RetryIntervalSec:  10,
		MaxRetries:        3,
		RecoveryThreshold: 2,
	}

	// Failure 1/3: stay up, use retry interval.
	tr := EvaluateTransition(m, probe.Result{OK: false, ErrorMsg: "timeout"}, false, now)
	if tr.NewStatus != domain.StatusUp || tr.ConsecutiveFails != 1 || tr.ConsecutiveOK != 0 {
		t.Fatalf("fail 1 unexpected: %+v", tr)
	}
	if tr.ShouldOpenIncident || tr.EventType != "" {
		t.Fatalf("fail 1 should not open incident: %+v", tr)
	}
	if got := NextInterval(m, tr.NewStatus, tr.ConsecutiveFails); got != 10*time.Second {
		t.Fatalf("fail 1 NextInterval = %v, want 10s", got)
	}

	// Failure 2/3: still up, still retry interval.
	m.Status, m.ConsecutiveFails, m.ConsecutiveOK = tr.NewStatus, tr.ConsecutiveFails, tr.ConsecutiveOK
	tr = EvaluateTransition(m, probe.Result{OK: false, ErrorMsg: "502"}, false, now.Add(10*time.Second))
	if tr.NewStatus != domain.StatusUp || tr.ConsecutiveFails != 2 || tr.ShouldOpenIncident {
		t.Fatalf("fail 2 unexpected: %+v", tr)
	}
	if got := NextInterval(m, tr.NewStatus, tr.ConsecutiveFails); got != 10*time.Second {
		t.Fatalf("fail 2 NextInterval = %v, want 10s", got)
	}

	// Failure 3/3: confirm DOWN, open incident, revert to IntervalSec.
	m.Status, m.ConsecutiveFails, m.ConsecutiveOK = tr.NewStatus, tr.ConsecutiveFails, tr.ConsecutiveOK
	tr = EvaluateTransition(m, probe.Result{OK: false, ErrorMsg: "connection refused"}, false, now.Add(20*time.Second))
	if tr.NewStatus != domain.StatusDown || tr.ConsecutiveFails != 3 || !tr.ShouldOpenIncident || tr.EventType != domain.EventDown {
		t.Fatalf("fail 3 unexpected: %+v", tr)
	}
	if got := NextInterval(m, tr.NewStatus, tr.ConsecutiveFails); got != 60*time.Second {
		t.Fatalf("fail 3 NextInterval = %v, want 60s", got)
	}

	// Failure 4 while already down: do not re-open incident.
	m.Status, m.ConsecutiveFails, m.ConsecutiveOK = tr.NewStatus, tr.ConsecutiveFails, tr.ConsecutiveOK
	tr = EvaluateTransition(m, probe.Result{OK: false, ErrorMsg: "still down"}, false, now.Add(80*time.Second))
	if tr.NewStatus != domain.StatusDown || tr.ShouldOpenIncident || tr.EventType != "" {
		t.Fatalf("fail 4 unexpected: %+v", tr)
	}

	// Recovery OK 1/2: remain down (anti-flap recovery threshold).
	m.Status, m.ConsecutiveFails, m.ConsecutiveOK = tr.NewStatus, tr.ConsecutiveFails, tr.ConsecutiveOK
	tr = EvaluateTransition(m, probe.Result{OK: true, LatencyMS: 35}, false, now.Add(140*time.Second))
	if tr.NewStatus != domain.StatusDown || tr.ConsecutiveOK != 1 || tr.ConsecutiveFails != 0 || tr.ShouldResolveIncident {
		t.Fatalf("ok 1 unexpected: %+v", tr)
	}

	// Recovery OK 2/2: transition to up and resolve incident.
	m.Status, m.ConsecutiveFails, m.ConsecutiveOK = tr.NewStatus, tr.ConsecutiveFails, tr.ConsecutiveOK
	tr = EvaluateTransition(m, probe.Result{OK: true, LatencyMS: 32}, false, now.Add(200*time.Second))
	if tr.NewStatus != domain.StatusUp || tr.ConsecutiveOK != 2 || !tr.ShouldResolveIncident || tr.EventType != domain.EventRecovered {
		t.Fatalf("ok 2 unexpected: %+v", tr)
	}
	if got := NextInterval(m, tr.NewStatus, tr.ConsecutiveFails); got != 60*time.Second {
		t.Fatalf("recovered NextInterval = %v, want 60s", got)
	}
}

func TestEvaluateTransitionDegradedAndTLSThrottle(t *testing.T) {
	now := time.Date(2026, 12, 28, 3, 0, 0, 0, time.UTC)
	m := &domain.Monitor{
		ID:            "m-tls",
		Name:          "Gateway",
		Type:          domain.TypeHTTP,
		Enabled:       true,
		Status:        domain.StatusUp,
		LatencyWarnMS: 500,
		TLSWarnDays:   14,
	}

	// High latency triggers degraded.
	tr := EvaluateTransition(m, probe.Result{OK: true, LatencyMS: 650}, false, now)
	if tr.NewStatus != domain.StatusDegraded || !tr.ShouldEmitDegraded || tr.EventType != domain.EventDegraded {
		t.Fatalf("high latency unexpected: %+v", tr)
	}

	// Staying degraded without TLS warn does not re-emit degraded.
	m.Status = domain.StatusDegraded
	tr = EvaluateTransition(m, probe.Result{OK: true, LatencyMS: 700}, false, now.Add(time.Minute))
	if tr.NewStatus != domain.StatusDegraded || tr.ShouldEmitDegraded || tr.ShouldEmitTLSWarn {
		t.Fatalf("steady degraded should not re-emit: %+v", tr)
	}

	// TLS expiring fires first time.
	tr = EvaluateTransition(m, probe.Result{OK: true, LatencyMS: 80, TLSDaysLeft: intPtr(10)}, false, now.Add(2*time.Minute))
	if tr.NewStatus != domain.StatusDegraded || !tr.ShouldEmitTLSWarn || tr.EventType != domain.EventTLSExpiring {
		t.Fatalf("first TLS warn unexpected: %+v", tr)
	}

	// Throttled within 24h.
	sentAt := now.Add(2 * time.Minute)
	m.LastTLSWarnSentAt = &sentAt
	tr = EvaluateTransition(m, probe.Result{OK: true, LatencyMS: 80, TLSDaysLeft: intPtr(10)}, false, sentAt.Add(12*time.Hour))
	if tr.NewStatus != domain.StatusDegraded || tr.ShouldEmitTLSWarn {
		t.Fatalf("TLS warn should be throttled within 24h: %+v", tr)
	}

	// Emits again after 24h.
	tr = EvaluateTransition(m, probe.Result{OK: true, LatencyMS: 80, TLSDaysLeft: intPtr(9)}, false, sentAt.Add(24*time.Hour))
	if tr.NewStatus != domain.StatusDegraded || !tr.ShouldEmitTLSWarn || tr.EventType != domain.EventTLSExpiring {
		t.Fatalf("TLS warn should re-emit after 24h: %+v", tr)
	}

	// Returning to healthy latency and valid cert moves back to up.
	tr = EvaluateTransition(m, probe.Result{OK: true, LatencyMS: 50, TLSDaysLeft: intPtr(60)}, false, sentAt.Add(25*time.Hour))
	if tr.NewStatus != domain.StatusUp || tr.ShouldResolveIncident {
		t.Fatalf("return from degraded to up unexpected: %+v", tr)
	}
}

func TestEvaluateTransitionPendingMaintenanceAndPaused(t *testing.T) {
	now := time.Date(2026, 12, 28, 3, 0, 0, 0, time.UTC)

	// Pending -> up on first OK.
	pending := &domain.Monitor{ID: "p1", Name: "New", Enabled: true, Status: domain.StatusPending, MaxRetries: 2}
	tr := EvaluateTransition(pending, probe.Result{OK: true, LatencyMS: 20}, false, now)
	if tr.NewStatus != domain.StatusUp || tr.ShouldResolveIncident || tr.ShouldOpenIncident {
		t.Fatalf("pending->up unexpected: %+v", tr)
	}

	// Maintenance suppresses outage notification flags even past MaxRetries.
	maint := &domain.Monitor{ID: "m1", Name: "DB", Enabled: true, Status: domain.StatusUp, MaxRetries: 1}
	tr = EvaluateTransition(maint, probe.Result{OK: false, ErrorMsg: "restart"}, true, now)
	if tr.NewStatus != domain.StatusMaintenance || tr.ShouldOpenIncident || tr.ShouldEmitDegraded || tr.EventType != "" {
		t.Fatalf("maintenance fail unexpected: %+v", tr)
	}
	if tr.ConsecutiveFails != 1 || tr.ConsecutiveOK != 0 {
		t.Fatalf("maintenance should still track failure counter: %+v", tr)
	}

	// Paused skips transitions entirely.
	paused := &domain.Monitor{ID: "z1", Name: "Off", Enabled: false, Status: domain.StatusPaused, ConsecutiveFails: 2, ConsecutiveOK: 0}
	tr = EvaluateTransition(paused, probe.Result{OK: true, LatencyMS: 10}, false, now)
	if tr.NewStatus != domain.StatusPaused || tr.ConsecutiveFails != 2 || tr.ConsecutiveOK != 0 {
		t.Fatalf("paused should skip transition: %+v", tr)
	}
}

func TestEvaluateTransitionHeartbeatMissed(t *testing.T) {
	now := time.Date(2026, 12, 28, 3, 0, 0, 0, time.UTC)
	m := &domain.Monitor{
		ID:         "hb1",
		Name:       "Backup Job",
		Type:       domain.TypeHeartbeat,
		Enabled:    true,
		Status:     domain.StatusUp,
		MaxRetries: 1,
	}
	res := probe.Result{
		OK:       false,
		ErrorMsg: "heartbeat missed",
		Meta:     map[string]any{"heartbeat_missed": true},
	}
	tr := EvaluateTransition(m, res, false, now)
	if tr.NewStatus != domain.StatusDown || !tr.ShouldOpenIncident || tr.EventType != domain.EventHeartbeatMissed {
		t.Fatalf("heartbeat missed unexpected: %+v", tr)
	}
}

func TestIsMonitorInMaintenanceOneTimeAndCron(t *testing.T) {
	m := &domain.Monitor{ID: "mon-1", NodeID: "node-1", GroupID: "grp-1", Enabled: true}
	other := &domain.Monitor{ID: "mon-2", NodeID: "node-2", GroupID: "grp-2", Enabled: true}

	// One-time window scoped to node-1.
	start := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	end := time.Date(2026, 12, 28, 11, 0, 0, 0, time.UTC)
	windows := []domain.MaintenanceWindow{
		{
			ID:        "w-once",
			ScopeType: domain.ResourceNode,
			ScopeID:   "node-1",
			StartsAt:  start,
			EndsAt:    end,
			Enabled:   true,
		},
		{
			ID:          "w-cron",
			ScopeType:   domain.ResourceGlobal,
			CronExpr:    "0 2 * * *", // daily 02:00 Asia/Shanghai
			DurationMin: 30,
			Timezone:    "Asia/Shanghai",
			Enabled:     true,
		},
		{
			ID:        "w-disabled",
			ScopeType: domain.ResourceGlobal,
			StartsAt:  start.Add(-time.Hour),
			EndsAt:    end.Add(time.Hour),
			Enabled:   false,
		},
	}

	if !IsMonitorInMaintenance(windows, m, start) {
		t.Fatalf("expected start boundary to match")
	}
	if IsMonitorInMaintenance(windows, m, end) {
		t.Fatalf("expected end boundary (half-open) not to match")
	}
	if IsMonitorInMaintenance(windows, other, start.Add(10*time.Minute)) {
		t.Fatalf("node-scoped window should not match other node")
	}

	shLoc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatalf("LoadLocation Asia/Shanghai: %v", err)
	}
	insideCron := time.Date(2026, 12, 29, 2, 15, 0, 0, shLoc).UTC()
	exactStartCron := time.Date(2026, 12, 29, 2, 0, 0, 0, shLoc).UTC()
	exactEndCron := time.Date(2026, 12, 29, 2, 30, 0, 0, shLoc).UTC()
	outsideCron := time.Date(2026, 12, 29, 3, 0, 0, 0, shLoc).UTC()

	if !IsMonitorInMaintenance(windows, other, exactStartCron) {
		t.Fatalf("expected cron exact start to match")
	}
	if !IsMonitorInMaintenance(windows, other, insideCron) {
		t.Fatalf("expected cron window middle to match")
	}
	if IsMonitorInMaintenance(windows, other, exactEndCron) {
		t.Fatalf("expected cron exact end (half-open) not to match")
	}
	if IsMonitorInMaintenance(windows, other, outsideCron) {
		t.Fatalf("expected outside cron window not to match")
	}
}

func TestIsHeartbeatOverdue(t *testing.T) {
	created := time.Date(2026, 12, 28, 1, 0, 0, 0, time.UTC)
	m := &domain.Monitor{
		ID:             "hb-1",
		Type:           domain.TypeHeartbeat,
		Enabled:        true,
		Status:         domain.StatusPending,
		IntervalSec:    60,
		GracePeriodSec: 30,
		CreatedAt:      created,
	}

	// No heartbeat yet: overdue only after created_at + 90s.
	if IsHeartbeatOverdue(m, created.Add(89*time.Second)) {
		t.Fatalf("fresh heartbeat should not be overdue at +89s")
	}
	if IsHeartbeatOverdue(m, created.Add(90*time.Second)) {
		t.Fatalf("fresh heartbeat should not be overdue at exact deadline +90s")
	}
	if !IsHeartbeatOverdue(m, created.Add(91*time.Second)) {
		t.Fatalf("fresh heartbeat should be overdue at +91s")
	}

	// After receiving a heartbeat, deadline shifts relative to LastCheckAt.
	last := created.Add(200 * time.Second)
	m.LastCheckAt = &last
	m.Status = domain.StatusUp
	if IsHeartbeatOverdue(m, last.Add(90*time.Second)) {
		t.Fatalf("heartbeat should not be overdue at LastCheckAt+90s")
	}
	if !IsHeartbeatOverdue(m, last.Add(91*time.Second)) {
		t.Fatalf("heartbeat should be overdue at LastCheckAt+91s")
	}

	// Paused heartbeat is never overdue.
	m.Status = domain.StatusPaused
	if IsHeartbeatOverdue(m, last.Add(time.Hour)) {
		t.Fatalf("paused heartbeat must not be overdue")
	}
}
