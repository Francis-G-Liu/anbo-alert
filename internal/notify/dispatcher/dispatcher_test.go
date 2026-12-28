package dispatcher

import (
	"context"
	"sync"
	"testing"
	"time"

	"anbo-alert/internal/domain"
	"anbo-alert/internal/notify"
)

type memStore struct {
	mu            sync.Mutex
	rules         []domain.AlertRule
	channels      map[string]*domain.BarkChannel
	logs          map[string]*domain.NotificationLog
	logOrder      []string
	openIncidents map[string]int
	monitors      map[string]*domain.Monitor
	nodes         map[string]*domain.Node
	groups        map[string]*domain.Group
	incUpdates    []incidentUpdate
}

type incidentUpdate struct {
	incidentID     string
	lastNotifiedAt time.Time
	repeatCount    int
	escalated      bool
	barkMessageID  string
}

func newMemStore() *memStore {
	return &memStore{
		channels:      make(map[string]*domain.BarkChannel),
		logs:          make(map[string]*domain.NotificationLog),
		openIncidents: make(map[string]int),
		monitors:      make(map[string]*domain.Monitor),
		nodes:         make(map[string]*domain.Node),
		groups:        make(map[string]*domain.Group),
	}
}

func (m *memStore) ListEnabledAlertRules(_ context.Context) ([]domain.AlertRule, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []domain.AlertRule
	for _, r := range m.rules {
		if r.Enabled {
			out = append(out, r)
		}
	}
	return out, nil
}

func (m *memStore) GetBarkChannel(_ context.Context, id string) (*domain.BarkChannel, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ch, ok := m.channels[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	cp := *ch
	return &cp, nil
}

func (m *memStore) SaveNotificationLog(_ context.Context, log *domain.NotificationLog) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *log
	if _, exists := m.logs[log.ID]; !exists {
		m.logOrder = append(m.logOrder, log.ID)
	}
	m.logs[log.ID] = &cp
	return nil
}

func (m *memStore) ListDueNotifications(_ context.Context, now time.Time, limit int) ([]domain.NotificationLog, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []domain.NotificationLog
	for _, id := range m.logOrder {
		l := m.logs[id]
		if l.Status != domain.NotifyPending {
			continue
		}
		if l.NextRetryAt != nil && l.NextRetryAt.After(now) {
			continue
		}
		out = append(out, *l)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out, nil
}

func (m *memStore) UpdateNotificationLog(_ context.Context, log *domain.NotificationLog) error {
	return m.SaveNotificationLog(context.Background(), log)
}

func (m *memStore) CountOpenIncidents(_ context.Context, ownerID string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.openIncidents[ownerID], nil
}

func (m *memStore) UpdateIncidentNotification(_ context.Context, incidentID string, lastNotifiedAt time.Time, repeatCount int, escalated bool, barkMessageID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.incUpdates = append(m.incUpdates, incidentUpdate{
		incidentID:     incidentID,
		lastNotifiedAt: lastNotifiedAt,
		repeatCount:    repeatCount,
		escalated:      escalated,
		barkMessageID:  barkMessageID,
	})
	return nil
}

func (m *memStore) GetMonitorContext(_ context.Context, monitorID string) (*domain.Monitor, *domain.Node, *domain.Group, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	mon, ok := m.monitors[monitorID]
	if !ok {
		return nil, nil, nil, domain.ErrNotFound
	}
	return mon, m.nodes[mon.NodeID], m.groups[mon.GroupID], nil
}

func (m *memStore) allLogs() []domain.NotificationLog {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]domain.NotificationLog, 0, len(m.logOrder))
	for _, id := range m.logOrder {
		out = append(out, *m.logs[id])
	}
	return out
}

type fakeNotifier struct {
	mu      sync.Mutex
	sent    []notify.Message
	results []notify.DeliveryResult
	callIdx int
}

func (f *fakeNotifier) Send(_ context.Context, _ *domain.BarkChannel, msg notify.Message) notify.DeliveryResult {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = append(f.sent, msg)
	if f.callIdx < len(f.results) {
		res := f.results[f.callIdx]
		f.callIdx++
		return res
	}
	f.callIdx++
	return notify.DeliveryResult{HTTPStatus: 200, ResponseBody: `{"code":200}`}
}

func TestIsInQuietHoursOvernight(t *testing.T) {
	qh := &domain.QuietHours{
		Enabled:  true,
		Start:    "23:00",
		End:      "07:00",
		Timezone: "Asia/Shanghai",
	}
	loc, _ := time.LoadLocation("Asia/Shanghai")
	cases := []struct {
		hour int
		min  int
		want bool
	}{
		{22, 59, false},
		{23, 0, true},
		{2, 30, true},
		{6, 59, true},
		{7, 0, false},
		{12, 0, false},
	}
	for _, tc := range cases {
		ts := time.Date(2026, 12, 28, tc.hour, tc.min, 0, 0, loc)
		if got := IsInQuietHours(qh, ts); got != tc.want {
			t.Errorf("%02d:%02d got %v, want %v", tc.hour, tc.min, got, tc.want)
		}
	}
}

func TestQuietHoursAndCriticalBypass(t *testing.T) {
	loc, _ := time.LoadLocation("Asia/Shanghai")
	now := time.Date(2026, 12, 28, 1, 30, 0, 0, loc) // 01:30 inside 23:00-07:00

	store := newMemStore()
	store.channels["ch-1"] = &domain.BarkChannel{ID: "ch-1", Enabled: true}
	store.rules = []domain.AlertRule{
		{
			ID:         "r-1",
			OwnerID:    "u-1",
			ScopeType:  domain.ResourceGlobal,
			Events:     []domain.AlertEventType{domain.EventDegraded, domain.EventDown},
			ChannelIDs: []string{"ch-1"},
			EventOverrides: map[domain.AlertEventType]domain.BarkDefaults{
				domain.EventDown: {Level: "critical"},
			},
			QuietHours: &domain.QuietHours{
				Enabled:             true,
				Start:               "23:00",
				End:                 "07:00",
				Timezone:            "Asia/Shanghai",
				AllowCriticalBypass: true,
			},
			Enabled: true,
		},
	}

	notif := &fakeNotifier{}
	var sseCount int
	d := New(store, notif, Options{
		Now: func() time.Time { return now },
		OnNotificationEvent: func(ev domain.SSEEvent) {
			sseCount++
		},
	})

	mon := &domain.Monitor{ID: "m-1", OwnerID: "u-1", Name: "Web"}
	if err := d.Dispatch(context.Background(), Event{Type: domain.EventDegraded, Monitor: mon, Timestamp: now}); err != nil {
		t.Fatal(err)
	}
	if err := d.Dispatch(context.Background(), Event{Type: domain.EventDown, Monitor: mon, Timestamp: now}); err != nil {
		t.Fatal(err)
	}
	if err := d.ProcessDue(context.Background()); err != nil {
		t.Fatal(err)
	}

	logs := store.allLogs()
	if len(logs) != 2 {
		t.Fatalf("expected 2 logs, got %d", len(logs))
	}
	if logs[0].Status != domain.NotifySuppressed {
		t.Fatalf("degraded alert should be suppressed in quiet hours, got %s", logs[0].Status)
	}
	if logs[1].Status != domain.NotifySent {
		t.Fatalf("critical DOWN alert should bypass quiet hours and send, got %s", logs[1].Status)
	}
	if sseCount != 2 {
		t.Fatalf("expected 2 SSE events (suppressed + sent), got %d", sseCount)
	}
}

func TestCooldownBadgeAndRecallOnRecovery(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	store := newMemStore()
	store.openIncidents["u-1"] = 4
	store.channels["ch-1"] = &domain.BarkChannel{
		ID:      "ch-1",
		Enabled: true,
		Defaults: domain.BarkDefaults{
			BadgeMode:    "open_incidents",
			UpdateSameID: true,
			RecallOnOk:   true,
		},
	}
	store.rules = []domain.AlertRule{
		{
			ID:          "r-1",
			OwnerID:     "u-1",
			ScopeType:   domain.ResourceMonitor,
			ScopeID:     "m-1",
			Events:      []domain.AlertEventType{domain.EventDown, domain.EventRecovered},
			ChannelIDs:  []string{"ch-1"},
			CooldownSec: 120,
			Enabled:     true,
		},
	}
	notif := &fakeNotifier{}
	d := New(store, notif, Options{Now: func() time.Time { return now }})
	mon := &domain.Monitor{ID: "m-1", OwnerID: "u-1", Name: "Redis"}
	inc := &domain.Incident{ID: "inc-7", MonitorID: "m-1", State: domain.IncidentOpen, StartedAt: now}

	// First DOWN queues with dynamic badge=4 and assigns BarkMessageID.
	if err := d.Dispatch(context.Background(), Event{Type: domain.EventDown, Monitor: mon, Incident: inc, Timestamp: now}); err != nil {
		t.Fatal(err)
	}
	// Second DOWN within cooldown window is suppressed.
	if err := d.Dispatch(context.Background(), Event{Type: domain.EventDown, Monitor: mon, Incident: inc, Timestamp: now.Add(30 * time.Second)}); err != nil {
		t.Fatal(err)
	}
	// RECOVERY recalls using the saved BarkMessageID.
	now = now.Add(40 * time.Second)
	if err := d.Dispatch(context.Background(), Event{Type: domain.EventRecovered, Monitor: mon, Incident: inc, Timestamp: now}); err != nil {
		t.Fatal(err)
	}
	if err := d.ProcessDue(context.Background()); err != nil {
		t.Fatal(err)
	}

	logs := store.allLogs()
	if len(logs) != 3 {
		t.Fatalf("expected 3 logs, got %d", len(logs))
	}
	if logs[0].Status != domain.NotifySent || logs[1].Status != domain.NotifySuppressed || logs[2].Status != domain.NotifySent {
		t.Fatalf("unexpected statuses: %s, %s, %s", logs[0].Status, logs[1].Status, logs[2].Status)
	}
	if len(notif.sent) != 2 {
		t.Fatalf("expected 2 delivered messages, got %d", len(notif.sent))
	}
	if notif.sent[0].Badge == nil || *notif.sent[0].Badge != 4 {
		t.Fatalf("expected badge=4, got %v", notif.sent[0].Badge)
	}
	if notif.sent[0].BarkMessageID != "anbo-inc-7" {
		t.Fatalf("expected BarkMessageID anbo-inc-7, got %q", notif.sent[0].BarkMessageID)
	}
	if !notif.sent[1].Delete || notif.sent[1].BarkMessageID != "anbo-inc-7" {
		t.Fatalf("expected recovery recall message, got %+v", notif.sent[1])
	}
}

func TestEscalationAndRepeatCap(t *testing.T) {
	base := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	now := base
	store := newMemStore()
	store.channels["ch-1"] = &domain.BarkChannel{ID: "ch-1", Enabled: true}
	store.monitors["m-1"] = &domain.Monitor{ID: "m-1", OwnerID: "u-1", Name: "DB", Status: domain.StatusDown}
	store.rules = []domain.AlertRule{
		{
			ID:                "r-1",
			OwnerID:           "u-1",
			ScopeType:         domain.ResourceGlobal,
			Events:            []domain.AlertEventType{domain.EventDown, domain.EventEscalated, domain.EventRepeat},
			ChannelIDs:        []string{"ch-1"},
			RepeatIntervalSec: 60,
			MaxRepeats:        2,
			EscalateAfterSec:  180,
			EscalateParams:    &domain.BarkDefaults{Level: "critical"},
			Enabled:           true,
		},
	}

	notif := &fakeNotifier{}
	d := New(store, notif, Options{Now: func() time.Time { return now }})

	inc := domain.Incident{
		ID:             "inc-10",
		MonitorID:      "m-1",
		State:          domain.IncidentOpen,
		StartedAt:      base,
		LastNotifiedAt: &base,
	}

	// +60s -> repeat #1
	now = base.Add(60 * time.Second)
	if err := d.ProcessEscalationsAndRepeats(context.Background(), []domain.Incident{inc}); err != nil {
		t.Fatal(err)
	}
	inc.RepeatCount = 1
	t1 := now
	inc.LastNotifiedAt = &t1

	// +120s -> repeat #2 (hits MaxRepeats=2)
	now = base.Add(120 * time.Second)
	if err := d.ProcessEscalationsAndRepeats(context.Background(), []domain.Incident{inc}); err != nil {
		t.Fatal(err)
	}
	inc.RepeatCount = 2
	t2 := now
	inc.LastNotifiedAt = &t2

	// +180s -> escalate fires, repeat #3 MUST NOT fire because MaxRepeats=2.
	now = base.Add(180 * time.Second)
	if err := d.ProcessEscalationsAndRepeats(context.Background(), []domain.Incident{inc}); err != nil {
		t.Fatal(err)
	}
	inc.Escalated = true
	t3 := now
	inc.LastNotifiedAt = &t3

	// +240s -> acknowledged incident must never repeat or escalate.
	ackInc := inc
	ackInc.State = domain.IncidentAcknowledged
	now = base.Add(240 * time.Second)
	if err := d.ProcessEscalationsAndRepeats(context.Background(), []domain.Incident{ackInc}); err != nil {
		t.Fatal(err)
	}

	if err := d.ProcessDue(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(notif.sent) != 3 {
		t.Fatalf("expected 3 sent (2 repeats + 1 escalation), got %d", len(notif.sent))
	}
	if notif.sent[0].EventType != domain.EventRepeat || notif.sent[1].EventType != domain.EventRepeat || notif.sent[2].EventType != domain.EventEscalated {
		t.Fatalf("unexpected event sequence: %s, %s, %s", notif.sent[0].EventType, notif.sent[1].EventType, notif.sent[2].EventType)
	}
	if notif.sent[2].Overrides.Level != "critical" {
		t.Fatalf("expected escalated override level=critical, got %q", notif.sent[2].Overrides.Level)
	}
}

func TestRetryBackoffAndPermanentFailure(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	store := newMemStore()
	store.channels["ch-1"] = &domain.BarkChannel{ID: "ch-1", Enabled: true}
	store.rules = []domain.AlertRule{
		{
			ID:         "r-1",
			OwnerID:    "u-1",
			ScopeType:  domain.ResourceGlobal,
			Events:     []domain.AlertEventType{domain.EventDown},
			ChannelIDs: []string{"ch-1"},
			Enabled:    true,
		},
	}

	notif := &fakeNotifier{
		results: []notify.DeliveryResult{
			{HTTPStatus: 503, ErrorMsg: "unavailable", Retryable: true},
			{HTTPStatus: 502, ErrorMsg: "bad gateway", Retryable: true},
			{HTTPStatus: 400, ErrorMsg: "bad device key", Retryable: false},
		},
	}
	d := New(store, notif, Options{
		Now:          func() time.Time { return now },
		MaxAttempts:  5,
		RetryBackoff: []time.Duration{10 * time.Second, 30 * time.Second, 2 * time.Minute},
	})

	if err := d.Dispatch(context.Background(), Event{
		Type:      domain.EventDown,
		Monitor:   &domain.Monitor{ID: "m-1", OwnerID: "u-1", Name: "Edge"},
		Timestamp: now,
	}); err != nil {
		t.Fatal(err)
	}

	// Attempt 1 fails retryably -> NextRetryAt = +10s.
	_ = d.ProcessDue(context.Background())
	l := store.allLogs()[0]
	if l.Status != domain.NotifyPending || l.Attempts != 1 || !l.NextRetryAt.Equal(now.Add(10*time.Second)) {
		t.Fatalf("after attempt 1 got status=%s attempts=%d next=%v", l.Status, l.Attempts, l.NextRetryAt)
	}

	// Before +10s, ProcessDue must not retry yet.
	now = now.Add(5 * time.Second)
	_ = d.ProcessDue(context.Background())
	if store.allLogs()[0].Attempts != 1 {
		t.Fatalf("should not retry before NextRetryAt")
	}

	// At +10s, attempt 2 fails retryably -> NextRetryAt = +30s.
	now = now.Add(5 * time.Second)
	_ = d.ProcessDue(context.Background())
	l = store.allLogs()[0]
	if l.Status != domain.NotifyPending || l.Attempts != 2 || !l.NextRetryAt.Equal(now.Add(30*time.Second)) {
		t.Fatalf("after attempt 2 got status=%s attempts=%d next=%v", l.Status, l.Attempts, l.NextRetryAt)
	}

	// At +40s, attempt 3 returns non-retryable 400 -> permanent NotifyFailed.
	now = now.Add(30 * time.Second)
	_ = d.ProcessDue(context.Background())
	l = store.allLogs()[0]
	if l.Status != domain.NotifyFailed || l.Attempts != 3 || l.NextRetryAt != nil {
		t.Fatalf("after non-retryable 400 got status=%s attempts=%d next=%v", l.Status, l.Attempts, l.NextRetryAt)
	}
}

func TestMaintenanceSuppressedAuditLog(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	store := newMemStore()
	store.rules = []domain.AlertRule{
		{
			ID:         "r-1",
			OwnerID:    "u-1",
			ScopeType:  domain.ResourceGroup,
			ScopeID:    "g-1",
			Events:     []domain.AlertEventType{domain.EventDown},
			ChannelIDs: []string{"ch-1"},
			Enabled:    true,
		},
	}
	d := New(store, &fakeNotifier{}, Options{Now: func() time.Time { return now }})
	err := d.DispatchMaintenanceSuppressed(context.Background(), Event{
		Type:      domain.EventDown,
		Monitor:   &domain.Monitor{ID: "m-1", GroupID: "g-1", OwnerID: "u-1", Name: "Worker"},
		Timestamp: now,
	}, "Weekly Patching")
	if err != nil {
		t.Fatal(err)
	}
	logs := store.allLogs()
	if len(logs) != 1 || logs[0].Status != domain.NotifySuppressed {
		t.Fatalf("expected 1 suppressed maintenance log, got %+v", logs)
	}
	if logs[0].ErrorMsg != "suppressed by maintenance window: Weekly Patching" {
		t.Fatalf("unexpected error msg: %q", logs[0].ErrorMsg)
	}
}

func TestWorkerPoolStartStopDeliversAsynchronously(t *testing.T) {
	now := time.Now().UTC()
	store := newMemStore()
	store.channels["ch-1"] = &domain.BarkChannel{ID: "ch-1", Enabled: true}
	store.rules = []domain.AlertRule{
		{
			ID:         "r-1",
			OwnerID:    "u-1",
			ScopeType:  domain.ResourceGlobal,
			Events:     []domain.AlertEventType{domain.EventDown},
			ChannelIDs: []string{"ch-1"},
			Enabled:    true,
		},
	}
	delivered := make(chan struct{}, 1)
	d := New(store, &fakeNotifier{}, Options{
		PollInterval: 50 * time.Millisecond,
		Workers:      2,
		Now:          func() time.Time { return now },
		OnNotificationEvent: func(ev domain.SSEEvent) {
			if ev.Payload["status"] == string(domain.NotifySent) {
				select {
				case delivered <- struct{}{}:
				default:
				}
			}
		},
	})
	d.Start(context.Background())
	defer d.Stop()

	if err := d.Dispatch(context.Background(), Event{
		Type:      domain.EventDown,
		Monitor:   &domain.Monitor{ID: "m-1", OwnerID: "u-1", Name: "Async"},
		Timestamp: now,
	}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-delivered:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for background worker delivery")
	}
}
