package dispatcher

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"anbo-alert/internal/domain"
	"anbo-alert/internal/notify"
	"anbo-alert/internal/notify/bark"
	"anbo-alert/internal/notify/template"
)

const (
	// DefaultMaxAttempts is the maximum delivery attempts before marking a log permanently failed.
	DefaultMaxAttempts = 5
	// DefaultPollInterval controls how frequently the background worker checks for due retries.
	DefaultPollInterval = 2 * time.Second
	// DefaultWorkers is the number of concurrent delivery worker goroutines.
	DefaultWorkers = 2
	// DefaultBatchLimit limits how many pending logs are fetched per poll cycle.
	DefaultBatchLimit = 50
)

// DefaultRetryBackoff defines exponential backoff delays after attempt 1, 2, 3, 4, 5+.
var DefaultRetryBackoff = []time.Duration{
	10 * time.Second,
	30 * time.Second,
	2 * time.Minute,
	10 * time.Minute,
	30 * time.Minute,
}

// Store defines the narrow persistence interface required by Dispatcher.
type Store interface {
	ListEnabledAlertRules(ctx context.Context) ([]domain.AlertRule, error)
	GetBarkChannel(ctx context.Context, id string) (*domain.BarkChannel, error)
	SaveNotificationLog(ctx context.Context, log *domain.NotificationLog) error
	ListDueNotifications(ctx context.Context, now time.Time, limit int) ([]domain.NotificationLog, error)
	UpdateNotificationLog(ctx context.Context, log *domain.NotificationLog) error
	CountOpenIncidents(ctx context.Context, ownerID string) (int, error)
	UpdateIncidentNotification(ctx context.Context, incidentID string, lastNotifiedAt time.Time, repeatCount int, escalated bool, barkMessageID string) error
	GetMonitorContext(ctx context.Context, monitorID string) (*domain.Monitor, *domain.Node, *domain.Group, error)
}

// Options configures a Dispatcher.
type Options struct {
	MaxAttempts    int
	RetryBackoff   []time.Duration
	PollInterval   time.Duration
	Workers        int
	BatchLimit     int
	BaseURL        string
	DeepLinkScheme string
	Now            func() time.Time
	// Authorize optionally verifies that ruleOwnerID is allowed to receive alerts for monitor.
	Authorize func(ctx context.Context, ruleOwnerID string, monitor *domain.Monitor) bool
	// OnNotificationEvent is an optional callback invoked for live SSE updates.
	OnNotificationEvent func(ev domain.SSEEvent)
}

// Event describes an alertable state change or reminder to match against alert rules.
type Event struct {
	Type           domain.AlertEventType
	Monitor        *domain.Monitor
	Node           *domain.Node
	Group          *domain.Group
	Incident       *domain.Incident
	Result         *domain.CheckResult
	PreviousStatus domain.MonitorStatus
	Status         domain.MonitorStatus
	Error          string
	LatencyMS      float64
	StatusCode     int
	TLSDaysLeft    *int
	DownCount      int
	Timestamp      time.Time
	BaseURL        string
	DeepLinkScheme string
	Overrides      *domain.BarkDefaults
}

// queuedMessage stores a non-secret notify.Message inside RequestSummary for durable retries.
type queuedMessage struct {
	EventType     domain.AlertEventType `json:"event_type"`
	Title         string                `json:"title,omitempty"`
	Subtitle      string                `json:"subtitle,omitempty"`
	Body          string                `json:"body,omitempty"`
	Markdown      string                `json:"markdown,omitempty"`
	Group         string                `json:"group,omitempty"`
	URL           string                `json:"url,omitempty"`
	Copy          string                `json:"copy,omitempty"`
	BarkMessageID string                `json:"bark_message_id,omitempty"`
	Badge         *int                  `json:"badge,omitempty"`
	Overrides     domain.BarkDefaults   `json:"overrides,omitempty"`
	Delete        bool                  `json:"delete,omitempty"`
}

func fromNotifyMessage(m notify.Message) queuedMessage {
	return queuedMessage{
		EventType:     m.EventType,
		Title:         m.Title,
		Subtitle:      m.Subtitle,
		Body:          m.Body,
		Markdown:      m.Markdown,
		Group:         m.Group,
		URL:           m.URL,
		Copy:          m.Copy,
		BarkMessageID: m.BarkMessageID,
		Badge:         m.Badge,
		Overrides:     m.Overrides,
		Delete:        m.Delete,
	}
}

func (q queuedMessage) toNotifyMessage() notify.Message {
	return notify.Message{
		EventType:     q.EventType,
		Title:         q.Title,
		Subtitle:      q.Subtitle,
		Body:          q.Body,
		Markdown:      q.Markdown,
		Group:         q.Group,
		URL:           q.URL,
		Copy:          q.Copy,
		BarkMessageID: q.BarkMessageID,
		Badge:         q.Badge,
		Overrides:     q.Overrides,
		Delete:        q.Delete,
	}
}

// Dispatcher evaluates alert rules, enforces anti-fatigue policies, persists notification logs,
// and delivers pending/retried notifications asynchronously via a worker pool.
type Dispatcher struct {
	store               Store
	notifier            notify.Notifier
	maxAttempts         int
	backoff             []time.Duration
	pollInterval        time.Duration
	workers             int
	batchLimit          int
	baseURL             string
	deepLinkScheme      string
	nowFn               func() time.Time
	authorize           func(ctx context.Context, ruleOwnerID string, monitor *domain.Monitor) bool
	OnNotificationEvent func(ev domain.SSEEvent)

	cooldownMu sync.Mutex
	cooldowns  map[string]time.Time

	inFlightMu sync.Mutex
	inFlight   map[string]struct{}

	wakeup chan struct{}

	runMu  sync.Mutex
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// New constructs a Dispatcher backed by store and notifier.
func New(store Store, notifier notify.Notifier, opts Options) *Dispatcher {
	maxAttempts := opts.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = DefaultMaxAttempts
	}
	backoff := opts.RetryBackoff
	if len(backoff) == 0 {
		backoff = DefaultRetryBackoff
	}
	pollInterval := opts.PollInterval
	if pollInterval <= 0 {
		pollInterval = DefaultPollInterval
	}
	workers := opts.Workers
	if workers <= 0 {
		workers = DefaultWorkers
	}
	batchLimit := opts.BatchLimit
	if batchLimit <= 0 {
		batchLimit = DefaultBatchLimit
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	return &Dispatcher{
		store:               store,
		notifier:            notifier,
		maxAttempts:         maxAttempts,
		backoff:             append([]time.Duration(nil), backoff...),
		pollInterval:        pollInterval,
		workers:             workers,
		batchLimit:          batchLimit,
		baseURL:             opts.BaseURL,
		deepLinkScheme:      opts.DeepLinkScheme,
		nowFn:               nowFn,
		authorize:           opts.Authorize,
		OnNotificationEvent: opts.OnNotificationEvent,
		cooldowns:           make(map[string]time.Time),
		inFlight:            make(map[string]struct{}),
		wakeup:              make(chan struct{}, 1),
	}
}

// Start launches the background retry/delivery worker pool. Calling Start while already running is a no-op.
func (d *Dispatcher) Start(ctx context.Context) {
	d.runMu.Lock()
	if d.cancel != nil {
		d.runMu.Unlock()
		return
	}
	workerCtx, cancel := context.WithCancel(ctx)
	d.cancel = cancel
	d.runMu.Unlock()

	jobs := make(chan domain.NotificationLog, d.batchLimit)
	for i := 0; i < d.workers; i++ {
		d.wg.Add(1)
		go func() {
			defer d.wg.Done()
			for logEntry := range jobs {
				d.deliverOne(workerCtx, logEntry)
				d.releaseInFlight(logEntry.ID)
			}
		}()
	}

	d.wg.Add(1)
	go func() {
		defer d.wg.Done()
		defer close(jobs)

		ticker := time.NewTicker(d.pollInterval)
		defer ticker.Stop()

		// Immediate initial sweep on startup for pending notifications left before restart.
		d.enqueueDue(workerCtx, jobs)

		for {
			select {
			case <-workerCtx.Done():
				return
			case <-d.wakeup:
				d.enqueueDue(workerCtx, jobs)
			case <-ticker.C:
				d.enqueueDue(workerCtx, jobs)
			}
		}
	}()
}

// Stop cancels background workers and waits for in-flight deliveries to exit.
func (d *Dispatcher) Stop() {
	d.runMu.Lock()
	cancel := d.cancel
	d.cancel = nil
	d.runMu.Unlock()
	if cancel != nil {
		cancel()
	}
	d.wg.Wait()
}

// ProcessDue synchronously fetches and delivers all currently due pending notifications.
// Useful for deterministic tests and manual retry triggers.
func (d *Dispatcher) ProcessDue(ctx context.Context) error {
	due, err := d.store.ListDueNotifications(ctx, d.nowFn(), d.batchLimit)
	if err != nil {
		return fmt.Errorf("list due notifications: %w", err)
	}
	for _, entry := range due {
		if !d.claimInFlight(entry.ID) {
			continue
		}
		d.deliverOne(ctx, entry)
		d.releaseInFlight(entry.ID)
	}
	return nil
}

// Dispatch matches ev against enabled alert rules, enforces quiet hours and cooldowns,
// persists NotificationLog entries, and wakes background workers.
func (d *Dispatcher) Dispatch(ctx context.Context, ev Event) error {
	rules, err := d.store.ListEnabledAlertRules(ctx)
	if err != nil {
		return fmt.Errorf("list enabled alert rules: %w", err)
	}
	now := d.eventTime(ev)
	openCounts := make(map[string]int)

	for i := range rules {
		rule := &rules[i]
		if !d.ruleMatchesScopeAndAuth(ctx, rule, ev) {
			continue
		}
		if !ruleHasEvent(rule, ev.Type) {
			continue
		}
		if _, err := d.dispatchForRule(ctx, rule, ev, now, openCounts); err != nil {
			return err
		}
	}
	return nil
}

// DispatchMaintenanceSuppressed records auditable suppressed NotificationLog entries for
// every rule/channel that would otherwise have received ev during a maintenance window.
func (d *Dispatcher) DispatchMaintenanceSuppressed(ctx context.Context, ev Event, windowName string) error {
	rules, err := d.store.ListEnabledAlertRules(ctx)
	if err != nil {
		return fmt.Errorf("list enabled alert rules: %w", err)
	}
	now := d.eventTime(ev)
	reason := "suppressed by maintenance window"
	if name := strings.TrimSpace(windowName); name != "" {
		reason = fmt.Sprintf("suppressed by maintenance window: %s", name)
	}

	vars := d.buildTemplateVars(ev, now)
	for i := range rules {
		rule := &rules[i]
		if !d.ruleMatchesScopeAndAuth(ctx, rule, ev) {
			continue
		}
		if !ruleHasEvent(rule, ev.Type) {
			continue
		}
		tmpl := d.renderForRule(rule, ev.Type, vars)
		for _, chID := range rule.ChannelIDs {
			if strings.TrimSpace(chID) == "" {
				continue
			}
			entry := d.newSuppressedLog(rule, chID, ev, tmpl, reason, now)
			if err := d.store.SaveNotificationLog(ctx, entry); err != nil {
				return fmt.Errorf("save maintenance suppressed log: %w", err)
			}
			d.emitEvent(entry, ev)
		}
	}
	return nil
}

// ProcessEscalationsAndRepeats evaluates open, unacknowledged incidents for escalation
// and repeat reminder notifications according to enabled alert rule policies.
func (d *Dispatcher) ProcessEscalationsAndRepeats(ctx context.Context, openIncidents []domain.Incident) error {
	if len(openIncidents) == 0 {
		return nil
	}
	rules, err := d.store.ListEnabledAlertRules(ctx)
	if err != nil {
		return fmt.Errorf("list enabled alert rules: %w", err)
	}
	if len(rules) == 0 {
		return nil
	}

	now := d.nowFn()
	openCounts := make(map[string]int)

	for i := range openIncidents {
		inc := openIncidents[i]
		if inc.State != domain.IncidentOpen {
			continue
		}
		monitor, node, group, err := d.store.GetMonitorContext(ctx, inc.MonitorID)
		if err != nil || monitor == nil {
			continue
		}

		lastNotified := inc.StartedAt
		if inc.LastNotifiedAt != nil && !inc.LastNotifiedAt.IsZero() {
			lastNotified = *inc.LastNotifiedAt
		}

		escalatedThisTick := inc.Escalated
		repeatCount := inc.RepeatCount
		repeatedThisTick := false

		baseEv := Event{
			Monitor:   monitor,
			Node:      node,
			Group:     group,
			Incident:  &inc,
			Status:    monitor.Status,
			Error:     inc.LastError,
			Timestamp: now,
		}

		for j := range rules {
			rule := &rules[j]
			if !d.ruleMatchesScopeAndAuth(ctx, rule, baseEv) {
				continue
			}

			// Escalation check: fires once per incident after EscalateAfterSec from StartedAt.
			if !escalatedThisTick && rule.EscalateAfterSec > 0 && ruleAcceptsEscalation(rule) {
				if !inc.StartedAt.IsZero() && now.Sub(inc.StartedAt) >= time.Duration(rule.EscalateAfterSec)*time.Second {
					escEv := baseEv
					escEv.Type = domain.EventEscalated
					escEv.Overrides = rule.EscalateParams
					incCopy := inc
					escEv.Incident = &incCopy

					sent, dispErr := d.dispatchForRule(ctx, rule, escEv, now, openCounts)
					if dispErr != nil {
						return dispErr
					}
					if sent {
						escalatedThisTick = true
						inc.Escalated = true
						inc.BarkMessageID = incCopy.BarkMessageID
						lastNotified = now
						t := now
						inc.LastNotifiedAt = &t
						if err := d.store.UpdateIncidentNotification(ctx, inc.ID, now, repeatCount, true, inc.BarkMessageID); err != nil {
							return fmt.Errorf("update escalated incident %s: %w", inc.ID, err)
						}
					}
				}
			}

			// Repeat check: fires every RepeatIntervalSec until MaxRepeats (0 = unlimited).
			if !repeatedThisTick && rule.RepeatIntervalSec > 0 && ruleAcceptsRepeat(rule) {
				withinLimit := rule.MaxRepeats <= 0 || repeatCount < rule.MaxRepeats
				if withinLimit && now.Sub(lastNotified) >= time.Duration(rule.RepeatIntervalSec)*time.Second {
					repEv := baseEv
					repEv.Type = domain.EventRepeat
					incCopy := inc
					repEv.Incident = &incCopy

					sent, dispErr := d.dispatchForRule(ctx, rule, repEv, now, openCounts)
					if dispErr != nil {
						return dispErr
					}
					if sent {
						repeatedThisTick = true
						repeatCount++
						inc.RepeatCount = repeatCount
						inc.BarkMessageID = incCopy.BarkMessageID
						lastNotified = now
						t := now
						inc.LastNotifiedAt = &t
						if err := d.store.UpdateIncidentNotification(ctx, inc.ID, now, repeatCount, inc.Escalated, inc.BarkMessageID); err != nil {
							return fmt.Errorf("update repeated incident %s: %w", inc.ID, err)
						}
					}
				}
			}
		}
	}
	return nil
}

// IsInQuietHours reports whether now falls within qh's daily Do Not Disturb window.
// Supports overnight windows such as 23:00-07:00 in the configured IANA timezone.
func IsInQuietHours(qh *domain.QuietHours, now time.Time) bool {
	if qh == nil || !qh.Enabled {
		return false
	}
	startMin, ok := parseHHMM(qh.Start)
	if !ok {
		return false
	}
	endMin, ok := parseHHMM(qh.End)
	if !ok {
		return false
	}
	loc := time.UTC
	if tz := strings.TrimSpace(qh.Timezone); tz != "" {
		if parsed, err := time.LoadLocation(tz); err == nil {
			loc = parsed
		}
	}
	t := now.In(loc)
	cur := t.Hour()*60 + t.Minute()

	if startMin == endMin {
		return true
	}
	if startMin < endMin {
		return cur >= startMin && cur < endMin
	}
	// Overnight window (e.g. 23:00 -> 07:00).
	return cur >= startMin || cur < endMin
}

func (d *Dispatcher) dispatchForRule(ctx context.Context, rule *domain.AlertRule, ev Event, now time.Time, openCounts map[string]int) (queuedAny bool, err error) {
	monitorID := ""
	if ev.Monitor != nil {
		monitorID = ev.Monitor.ID
	}

	// Enforce cooldown only for initial/recurring alert triggers (never recovery, escalation, repeat, or test).
	cooldownKey := fmt.Sprintf("%s:%s:%s", rule.ID, monitorID, ev.Type)
	cooldownBlocked := false
	if appliesCooldown(ev.Type) && rule.CooldownSec > 0 {
		d.cooldownMu.Lock()
		if last, ok := d.cooldowns[cooldownKey]; ok && now.Sub(last) < time.Duration(rule.CooldownSec)*time.Second {
			cooldownBlocked = true
		}
		d.cooldownMu.Unlock()
	}

	vars := d.buildTemplateVars(ev, now)
	rendered := d.renderForRule(rule, ev.Type, vars)
	ruleOverride := rule.EventOverrides[ev.Type]
	if ev.Overrides != nil {
		ruleOverride = bark.MergeDefaults(ruleOverride, *ev.Overrides)
	}

	var incidentBarkID string
	barkIDChanged := false
	if ev.Incident != nil {
		incidentBarkID = ev.Incident.BarkMessageID
	}

	for _, chID := range rule.ChannelIDs {
		chID = strings.TrimSpace(chID)
		if chID == "" {
			continue
		}
		ch, err := d.store.GetBarkChannel(ctx, chID)
		if err != nil || ch == nil || !ch.Enabled {
			errMsg := "channel not found or disabled"
			if err != nil {
				errMsg = fmt.Sprintf("load channel: %v", err)
			}
			entry := d.newFailedLog(rule, chID, ev, rendered, errMsg, now)
			if saveErr := d.store.SaveNotificationLog(ctx, entry); saveErr != nil {
				return queuedAny, fmt.Errorf("save failed notification log: %w", saveErr)
			}
			d.emitEvent(entry, ev)
			continue
		}

		if cooldownBlocked {
			entry := d.newSuppressedLog(rule, chID, ev, rendered, "suppressed by cooldown", now)
			if saveErr := d.store.SaveNotificationLog(ctx, entry); saveErr != nil {
				return queuedAny, fmt.Errorf("save cooldown suppressed log: %w", saveErr)
			}
			d.emitEvent(entry, ev)
			continue
		}

		effective := bark.MergeDefaults(ch.Defaults, ruleOverride)

		if IsInQuietHours(rule.QuietHours, now) {
			isCritical := effective.Level == "critical"
			if !(rule.QuietHours.AllowCriticalBypass && isCritical) {
				entry := d.newSuppressedLog(rule, chID, ev, rendered, "suppressed by quiet hours", now)
				if saveErr := d.store.SaveNotificationLog(ctx, entry); saveErr != nil {
					return queuedAny, fmt.Errorf("save quiet-hours suppressed log: %w", saveErr)
				}
				d.emitEvent(entry, ev)
				continue
			}
		}

		msg := notify.Message{
			EventType: ev.Type,
			Title:     rendered.Title,
			Subtitle:  rendered.Subtitle,
			Body:      rendered.Body,
			Markdown:  rendered.Markdown,
			Group:     rendered.Group,
			URL:       rendered.URL,
			Copy:      rendered.Copy,
			Overrides: ruleOverride,
		}

		if ev.Incident != nil {
			if ev.Type == domain.EventRecovered && effective.RecallOnOk && incidentBarkID != "" {
				msg.BarkMessageID = incidentBarkID
				msg.Delete = true
			} else if effective.UpdateSameID || (effective.RecallOnOk && ev.Type != domain.EventRecovered) {
				if incidentBarkID == "" {
					incidentBarkID = "anbo-" + ev.Incident.ID
					ev.Incident.BarkMessageID = incidentBarkID
					barkIDChanged = true
				}
				msg.BarkMessageID = incidentBarkID
			}
		}

		if effective.BadgeMode == "open_incidents" && !msg.Delete {
			count, ok := openCounts[rule.OwnerID]
			if !ok {
				c, countErr := d.store.CountOpenIncidents(ctx, rule.OwnerID)
				if countErr == nil {
					count = c
					openCounts[rule.OwnerID] = c
				}
			}
			badge := count
			msg.Badge = &badge
		}

		summaryBytes, _ := marshalPendingSummary(msg, nil)
		nextRun := d.nowFn()
		entry := &domain.NotificationLog{
			ID:             newID(),
			OwnerID:        rule.OwnerID,
			RuleID:         rule.ID,
			ChannelID:      chID,
			MonitorID:      monitorID,
			EventType:      ev.Type,
			BarkMessageID:  msg.BarkMessageID,
			RequestSummary: summaryBytes,
			Encrypted:      ch.EncEnabled && !msg.Delete,
			Status:         domain.NotifyPending,
			Attempts:       0,
			MaxAttempts:    d.maxAttempts,
			NextRetryAt:    &nextRun,
			CreatedAt:      now,
		}
		if ev.Incident != nil {
			entry.IncidentID = ev.Incident.ID
		}

		if err := d.store.SaveNotificationLog(ctx, entry); err != nil {
			return queuedAny, fmt.Errorf("save pending notification log: %w", err)
		}
		queuedAny = true
	}

	if queuedAny {
		if appliesCooldown(ev.Type) && rule.CooldownSec > 0 {
			d.cooldownMu.Lock()
			d.cooldowns[cooldownKey] = now
			d.cooldownMu.Unlock()
		}
		if ev.Incident != nil && ev.Type != domain.EventEscalated && ev.Type != domain.EventRepeat {
			if barkIDChanged || ev.Incident.LastNotifiedAt == nil {
				_ = d.store.UpdateIncidentNotification(ctx, ev.Incident.ID, now, ev.Incident.RepeatCount, ev.Incident.Escalated, incidentBarkID)
			}
		}
		d.signalWakeup()
	}

	return queuedAny, nil
}

func (d *Dispatcher) enqueueDue(ctx context.Context, jobs chan<- domain.NotificationLog) {
	due, err := d.store.ListDueNotifications(ctx, d.nowFn(), d.batchLimit)
	if err != nil {
		return
	}
	for _, entry := range due {
		if !d.claimInFlight(entry.ID) {
			continue
		}
		select {
		case jobs <- entry:
		case <-ctx.Done():
			d.releaseInFlight(entry.ID)
			return
		}
	}
}

func (d *Dispatcher) deliverOne(ctx context.Context, entry domain.NotificationLog) {
	now := d.nowFn()
	if entry.MaxAttempts <= 0 {
		entry.MaxAttempts = d.maxAttempts
	}

	ch, err := d.store.GetBarkChannel(ctx, entry.ChannelID)
	if err != nil || ch == nil || !ch.Enabled {
		entry.Attempts++
		entry.Status = domain.NotifyFailed
		entry.NextRetryAt = nil
		if err != nil {
			entry.ErrorMsg = fmt.Sprintf("load bark channel: %v", err)
		} else {
			entry.ErrorMsg = "bark channel not found or disabled"
		}
		_ = d.store.UpdateNotificationLog(ctx, &entry)
		d.emitLogEvent(&entry)
		return
	}

	msg, err := unmarshalQueuedMessage(entry)
	if err != nil {
		entry.Attempts++
		entry.Status = domain.NotifyFailed
		entry.NextRetryAt = nil
		entry.ErrorMsg = fmt.Sprintf("decode queued message: %v", err)
		_ = d.store.UpdateNotificationLog(ctx, &entry)
		d.emitLogEvent(&entry)
		return
	}

	entry.Attempts++
	res := d.notifier.Send(ctx, ch, msg)
	entry.HTTPStatus = res.HTTPStatus
	entry.ResponseBody = res.ResponseBody
	entry.Encrypted = res.Encrypted
	entry.ErrorMsg = res.ErrorMsg

	if res.ErrorMsg == "" {
		entry.Status = domain.NotifySent
		entry.SentAt = &now
		entry.NextRetryAt = nil
		if len(res.RequestSummary) > 0 {
			entry.RequestSummary = res.RequestSummary
		}
	} else if !res.Retryable || entry.Attempts >= entry.MaxAttempts {
		entry.Status = domain.NotifyFailed
		entry.NextRetryAt = nil
		if len(res.RequestSummary) > 0 {
			entry.RequestSummary = res.RequestSummary
		}
	} else {
		entry.Status = domain.NotifyPending
		next := now.Add(d.backoffForAttempt(entry.Attempts))
		entry.NextRetryAt = &next
		if merged, mergeErr := marshalPendingSummary(msg, res.RequestSummary); mergeErr == nil {
			entry.RequestSummary = merged
		}
	}

	_ = d.store.UpdateNotificationLog(ctx, &entry)
	if entry.Status == domain.NotifySent || entry.Status == domain.NotifyFailed {
		d.emitLogEvent(&entry)
	}
}

func (d *Dispatcher) backoffForAttempt(attempt int) time.Duration {
	if len(d.backoff) == 0 {
		return 10 * time.Second
	}
	idx := attempt - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(d.backoff) {
		idx = len(d.backoff) - 1
	}
	return d.backoff[idx]
}

func (d *Dispatcher) claimInFlight(id string) bool {
	d.inFlightMu.Lock()
	defer d.inFlightMu.Unlock()
	if _, exists := d.inFlight[id]; exists {
		return false
	}
	d.inFlight[id] = struct{}{}
	return true
}

func (d *Dispatcher) releaseInFlight(id string) {
	d.inFlightMu.Lock()
	delete(d.inFlight, id)
	d.inFlightMu.Unlock()
}

func (d *Dispatcher) signalWakeup() {
	select {
	case d.wakeup <- struct{}{}:
	default:
	}
}

func (d *Dispatcher) eventTime(ev Event) time.Time {
	if !ev.Timestamp.IsZero() {
		return ev.Timestamp
	}
	return d.nowFn()
}

func (d *Dispatcher) buildTemplateVars(ev Event, now time.Time) map[string]string {
	baseURL := ev.BaseURL
	if baseURL == "" {
		baseURL = d.baseURL
	}
	scheme := ev.DeepLinkScheme
	if scheme == "" {
		scheme = d.deepLinkScheme
	}
	return template.BuildContext(template.ContextInput{
		EventType:      ev.Type,
		Group:          ev.Group,
		Node:           ev.Node,
		Monitor:        ev.Monitor,
		Incident:       ev.Incident,
		Result:         ev.Result,
		PreviousStatus: ev.PreviousStatus,
		Status:         ev.Status,
		Error:          ev.Error,
		LatencyMS:      ev.LatencyMS,
		StatusCode:     ev.StatusCode,
		TLSDaysLeft:    ev.TLSDaysLeft,
		DownCount:      ev.DownCount,
		Timestamp:      now,
		BaseURL:        baseURL,
		DeepLinkScheme: scheme,
	})
}

func (d *Dispatcher) renderForRule(rule *domain.AlertRule, evType domain.AlertEventType, vars map[string]string) domain.AlertTemplate {
	base := template.DefaultTemplate(evType)
	if rule != nil && rule.Templates != nil {
		if custom, ok := rule.Templates[evType]; ok {
			base = template.MergeTemplate(base, custom)
		}
	}
	return template.RenderTemplate(base, vars)
}

func (d *Dispatcher) ruleMatchesScopeAndAuth(ctx context.Context, rule *domain.AlertRule, ev Event) bool {
	if rule == nil || !rule.Enabled {
		return false
	}
	if d.authorize != nil && !d.authorize(ctx, rule.OwnerID, ev.Monitor) {
		return false
	}
	switch rule.ScopeType {
	case domain.ResourceGlobal:
		if d.authorize != nil {
			return true
		}
		if ev.Monitor == nil || rule.OwnerID == "" || ev.Monitor.OwnerID == "" {
			return true
		}
		return ev.Monitor.OwnerID == rule.OwnerID
	case domain.ResourceGroup:
		if rule.ScopeID == "" {
			return false
		}
		if ev.Monitor != nil && ev.Monitor.GroupID == rule.ScopeID {
			return true
		}
		if ev.Group != nil && ev.Group.ID == rule.ScopeID {
			return true
		}
		if ev.Node != nil && ev.Node.GroupID == rule.ScopeID {
			return true
		}
		return false
	case domain.ResourceNode:
		if rule.ScopeID == "" {
			return false
		}
		if ev.Monitor != nil && ev.Monitor.NodeID == rule.ScopeID {
			return true
		}
		if ev.Node != nil && ev.Node.ID == rule.ScopeID {
			return true
		}
		return false
	case domain.ResourceMonitor:
		return rule.ScopeID != "" && ev.Monitor != nil && ev.Monitor.ID == rule.ScopeID
	default:
		return false
	}
}

func (d *Dispatcher) newSuppressedLog(rule *domain.AlertRule, chID string, ev Event, tmpl domain.AlertTemplate, reason string, now time.Time) *domain.NotificationLog {
	preview, _ := json.Marshal(map[string]any{
		"event_type": string(ev.Type),
		"suppressed": true,
		"reason":     reason,
		"payload": map[string]any{
			"title":    tmpl.Title,
			"subtitle": tmpl.Subtitle,
			"body":     tmpl.Body,
			"markdown": tmpl.Markdown,
			"group":    tmpl.Group,
		},
	})
	entry := &domain.NotificationLog{
		ID:             newID(),
		OwnerID:        rule.OwnerID,
		RuleID:         rule.ID,
		ChannelID:      chID,
		EventType:      ev.Type,
		RequestSummary: preview,
		Status:         domain.NotifySuppressed,
		ErrorMsg:       reason,
		CreatedAt:      now,
	}
	if ev.Monitor != nil {
		entry.MonitorID = ev.Monitor.ID
	}
	if ev.Incident != nil {
		entry.IncidentID = ev.Incident.ID
	}
	return entry
}

func (d *Dispatcher) newFailedLog(rule *domain.AlertRule, chID string, ev Event, tmpl domain.AlertTemplate, errMsg string, now time.Time) *domain.NotificationLog {
	preview, _ := json.Marshal(map[string]any{
		"event_type": string(ev.Type),
		"payload": map[string]any{
			"title":    tmpl.Title,
			"subtitle": tmpl.Subtitle,
			"body":     tmpl.Body,
			"markdown": tmpl.Markdown,
			"group":    tmpl.Group,
		},
	})
	entry := &domain.NotificationLog{
		ID:             newID(),
		OwnerID:        rule.OwnerID,
		RuleID:         rule.ID,
		ChannelID:      chID,
		EventType:      ev.Type,
		RequestSummary: preview,
		Status:         domain.NotifyFailed,
		MaxAttempts:    d.maxAttempts,
		ErrorMsg:       errMsg,
		CreatedAt:      now,
	}
	if ev.Monitor != nil {
		entry.MonitorID = ev.Monitor.ID
	}
	if ev.Incident != nil {
		entry.IncidentID = ev.Incident.ID
	}
	return entry
}

func (d *Dispatcher) emitEvent(entry *domain.NotificationLog, ev Event) {
	if d.OnNotificationEvent == nil || entry == nil {
		return
	}
	sse := domain.SSEEvent{
		Type:      "notification.sent",
		OwnerID:   entry.OwnerID,
		MonitorID: entry.MonitorID,
		Payload: map[string]any{
			"id":          entry.ID,
			"rule_id":     entry.RuleID,
			"channel_id":  entry.ChannelID,
			"incident_id": entry.IncidentID,
			"monitor_id":  entry.MonitorID,
			"event_type":  string(entry.EventType),
			"status":      string(entry.Status),
			"attempts":    entry.Attempts,
			"error_msg":   entry.ErrorMsg,
		},
		Timestamp: d.nowFn(),
	}
	if ev.Group != nil {
		sse.GroupID = ev.Group.ID
	} else if ev.Monitor != nil {
		sse.GroupID = ev.Monitor.GroupID
	}
	if ev.Node != nil {
		sse.NodeID = ev.Node.ID
	} else if ev.Monitor != nil {
		sse.NodeID = ev.Monitor.NodeID
	}
	d.OnNotificationEvent(sse)
}

func (d *Dispatcher) emitLogEvent(entry *domain.NotificationLog) {
	d.emitEvent(entry, Event{})
}

func ruleHasEvent(rule *domain.AlertRule, evType domain.AlertEventType) bool {
	for _, e := range rule.Events {
		if e == evType {
			return true
		}
	}
	return false
}

func ruleAcceptsEscalation(rule *domain.AlertRule) bool {
	return ruleHasEvent(rule, domain.EventEscalated) ||
		ruleHasEvent(rule, domain.EventDown) ||
		ruleHasEvent(rule, domain.EventHeartbeatMissed)
}

func ruleAcceptsRepeat(rule *domain.AlertRule) bool {
	return ruleHasEvent(rule, domain.EventRepeat) ||
		ruleHasEvent(rule, domain.EventDown) ||
		ruleHasEvent(rule, domain.EventHeartbeatMissed)
}

func appliesCooldown(evType domain.AlertEventType) bool {
	switch evType {
	case domain.EventDown, domain.EventDegraded, domain.EventTLSExpiring, domain.EventHeartbeatMissed:
		return true
	default:
		return false
	}
}

func parseHHMM(s string) (int, bool) {
	parts := strings.Split(strings.TrimSpace(s), ":")
	if len(parts) != 2 {
		return 0, false
	}
	h, err := strconv.Atoi(parts[0])
	if err != nil || h < 0 || h > 23 {
		return 0, false
	}
	m, err := strconv.Atoi(parts[1])
	if err != nil || m < 0 || m > 59 {
		return 0, false
	}
	return h*60 + m, true
}

func marshalPendingSummary(msg notify.Message, lastSummary []byte) (json.RawMessage, error) {
	payload := map[string]any{
		"event_type": string(msg.EventType),
		"message":    fromNotifyMessage(msg),
	}
	if len(lastSummary) > 0 {
		var prev map[string]any
		if json.Unmarshal(lastSummary, &prev) == nil {
			payload["last_attempt"] = prev
		}
	}
	return json.Marshal(payload)
}

func newID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("ntf-%d", time.Now().UnixNano())
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	var dst [36]byte
	hex.Encode(dst[0:8], b[0:4])
	dst[8] = '-'
	hex.Encode(dst[9:13], b[4:6])
	dst[13] = '-'
	hex.Encode(dst[14:18], b[6:8])
	dst[18] = '-'
	hex.Encode(dst[19:23], b[8:10])
	dst[23] = '-'
	hex.Encode(dst[24:36], b[10:16])
	return string(dst[:])
}

func unmarshalQueuedMessage(entry domain.NotificationLog) (notify.Message, error) {
	if len(entry.RequestSummary) == 0 {
		return notify.Message{}, fmt.Errorf("missing request_summary for retry")
	}
	var env struct {
		Message *queuedMessage `json:"message"`
	}
	if err := json.Unmarshal(entry.RequestSummary, &env); err != nil {
		return notify.Message{}, err
	}
	if env.Message != nil {
		m := env.Message.toNotifyMessage()
		if m.EventType == "" {
			m.EventType = entry.EventType
		}
		if m.BarkMessageID == "" {
			m.BarkMessageID = entry.BarkMessageID
		}
		return m, nil
	}
	// Fallback if a legacy log only persisted a flat payload object.
	var flat struct {
		Payload *queuedMessage `json:"payload"`
	}
	if err := json.Unmarshal(entry.RequestSummary, &flat); err == nil && flat.Payload != nil {
		m := flat.Payload.toNotifyMessage()
		m.EventType = entry.EventType
		m.BarkMessageID = entry.BarkMessageID
		return m, nil
	}
	return notify.Message{}, fmt.Errorf("request_summary does not contain a retryable message")
}
