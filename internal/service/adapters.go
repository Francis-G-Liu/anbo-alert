package service

import (
	"context"
	"errors"
	"time"

	"anbo-alert/internal/domain"
	"anbo-alert/internal/notify/dispatcher"
	"anbo-alert/internal/probe"
	"anbo-alert/internal/scheduler"
	"anbo-alert/internal/store"
)

var systemAdmin = &domain.User{
	ID:   "__system__",
	Role: domain.RoleAdmin,
}

// SchedulerStoreAdapter adapts *store.Store to scheduler.Store.
type SchedulerStoreAdapter struct {
	st *store.Store
}

// NewSchedulerStoreAdapter constructs a scheduler.Store adapter.
func NewSchedulerStoreAdapter(st *store.Store) *SchedulerStoreAdapter {
	return &SchedulerStoreAdapter{st: st}
}

func (a *SchedulerStoreAdapter) ListEnabledMonitors(ctx context.Context) ([]domain.Monitor, error) {
	items, err := a.st.ListEnabledMonitors(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]domain.Monitor, 0, len(items))
	for _, m := range items {
		if m != nil {
			out = append(out, *m)
		}
	}
	return out, nil
}

func (a *SchedulerStoreAdapter) GetMonitorByID(ctx context.Context, id string) (*domain.Monitor, error) {
	return a.st.GetMonitor(ctx, id)
}

func (a *SchedulerStoreAdapter) RecordCheckResult(ctx context.Context, res *domain.CheckResult, m *domain.Monitor) error {
	if res != nil {
		if err := a.st.InsertCheckResult(ctx, res); err != nil {
			return err
		}
	}
	if m != nil {
		return a.st.UpdateMonitorState(ctx, m.ID, store.MonitorStateUpdate{
			Status:            m.Status,
			ConsecutiveFails:  m.ConsecutiveFails,
			ConsecutiveOK:     m.ConsecutiveOK,
			LastCheckAt:       m.LastCheckAt,
			LastLatencyMS:     m.LastLatencyMS,
			LastStatusCode:    m.LastStatusCode,
			LastError:         m.LastError,
			LastTLSWarnSentAt: m.LastTLSWarnSentAt,
			TLSExpiresAt:      m.TLSExpiresAt,
			TLSDaysLeft:       m.TLSDaysLeft,
			NextRunAt:         m.NextRunAt,
		})
	}
	return nil
}

func (a *SchedulerStoreAdapter) ListEnabledMaintenanceWindows(ctx context.Context) ([]domain.MaintenanceWindow, error) {
	items, err := a.st.ListMaintenance(ctx, "")
	if err != nil {
		return nil, err
	}
	out := make([]domain.MaintenanceWindow, 0, len(items))
	for _, w := range items {
		if w != nil && w.Enabled {
			out = append(out, *w)
		}
	}
	return out, nil
}

func (a *SchedulerStoreAdapter) OpenIncident(ctx context.Context, inc *domain.Incident) error {
	return a.st.CreateIncident(ctx, inc)
}

func (a *SchedulerStoreAdapter) GetOpenIncidentByMonitor(ctx context.Context, monitorID string) (*domain.Incident, error) {
	inc, err := a.st.GetOpenIncidentForMonitor(ctx, monitorID)
	if errors.Is(err, domain.ErrNotFound) {
		return nil, nil
	}
	return inc, err
}

func (a *SchedulerStoreAdapter) UpdateIncidentError(ctx context.Context, id, lastError, summary string, now time.Time) error {
	inc, err := a.st.GetIncident(ctx, id)
	if err != nil {
		return err
	}
	inc.LastError = lastError
	if summary != "" {
		inc.Summary = summary
	}
	inc.DurationSec = int64(now.Sub(inc.StartedAt).Seconds())
	if inc.DurationSec < 0 {
		inc.DurationSec = 0
	}
	inc.UpdatedAt = now
	return a.st.UpdateIncident(ctx, inc)
}

func (a *SchedulerStoreAdapter) ResolveIncident(ctx context.Context, id string, resolvedAt time.Time) (*domain.Incident, error) {
	if err := a.st.ResolveIncident(ctx, id, resolvedAt); err != nil {
		return nil, err
	}
	return a.st.GetIncident(ctx, id)
}

func (a *SchedulerStoreAdapter) ListOpenIncidents(ctx context.Context) ([]domain.Incident, error) {
	openItems, err := a.st.ListIncidentsForUser(ctx, systemAdmin, store.IncidentFilter{
		State: domain.IncidentOpen,
		Limit: 500,
	})
	if err != nil {
		return nil, err
	}
	ackItems, err := a.st.ListIncidentsForUser(ctx, systemAdmin, store.IncidentFilter{
		State: domain.IncidentAcknowledged,
		Limit: 500,
	})
	if err != nil {
		return nil, err
	}
	out := make([]domain.Incident, 0, len(openItems)+len(ackItems))
	for _, it := range openItems {
		if it != nil {
			out = append(out, *it)
		}
	}
	for _, it := range ackItems {
		if it != nil {
			out = append(out, *it)
		}
	}
	return out, nil
}

func (a *SchedulerStoreAdapter) RecomputeNodeStatus(ctx context.Context, nodeID string) (*domain.Node, error) {
	if nodeID == "" {
		return nil, nil
	}
	if _, err := a.st.RecalculateNodeStatus(ctx, nodeID); err != nil {
		return nil, err
	}
	return a.st.GetNode(ctx, nodeID)
}

func (a *SchedulerStoreAdapter) ComputeRollupsSince(ctx context.Context, since time.Time) error {
	_, err := a.st.ComputeRollupsSince(ctx, since)
	return err
}

func (a *SchedulerStoreAdapter) CleanupOldRecords(ctx context.Context, rawDays, hourlyDays, dailyDays int, _ time.Time) error {
	_, err := a.st.CleanupOldRecords(ctx, rawDays, hourlyDays, dailyDays)
	return err
}

// DispatcherStoreAdapter adapts *store.Store to dispatcher.Store.
type DispatcherStoreAdapter struct {
	st *store.Store
}

// NewDispatcherStoreAdapter constructs a dispatcher.Store adapter.
func NewDispatcherStoreAdapter(st *store.Store) *DispatcherStoreAdapter {
	return &DispatcherStoreAdapter{st: st}
}

func (a *DispatcherStoreAdapter) ListEnabledAlertRules(ctx context.Context) ([]domain.AlertRule, error) {
	items, err := a.st.ListAlertRules(ctx, "")
	if err != nil {
		return nil, err
	}
	out := make([]domain.AlertRule, 0, len(items))
	for _, r := range items {
		if r != nil && r.Enabled {
			out = append(out, *r)
		}
	}
	return out, nil
}

func (a *DispatcherStoreAdapter) GetBarkChannel(ctx context.Context, id string) (*domain.BarkChannel, error) {
	return a.st.GetBarkChannel(ctx, id)
}

func (a *DispatcherStoreAdapter) SaveNotificationLog(ctx context.Context, log *domain.NotificationLog) error {
	return a.st.CreateNotificationLog(ctx, log)
}

func (a *DispatcherStoreAdapter) ListDueNotifications(ctx context.Context, now time.Time, limit int) ([]domain.NotificationLog, error) {
	items, err := a.st.ListDuePendingNotifications(ctx, now, limit)
	if err != nil {
		return nil, err
	}
	out := make([]domain.NotificationLog, 0, len(items))
	for _, it := range items {
		if it != nil {
			out = append(out, *it)
		}
	}
	return out, nil
}

func (a *DispatcherStoreAdapter) UpdateNotificationLog(ctx context.Context, log *domain.NotificationLog) error {
	return a.st.UpdateNotificationLog(ctx, log)
}

func (a *DispatcherStoreAdapter) CountOpenIncidents(ctx context.Context, ownerID string) (int, error) {
	user, err := a.st.GetUserByID(ctx, ownerID)
	if err != nil {
		return 0, err
	}
	sum, err := a.st.GetDashboardSummaryForUser(ctx, user)
	if err != nil {
		return 0, err
	}
	return sum.OpenIncidents, nil
}

func (a *DispatcherStoreAdapter) UpdateIncidentNotification(ctx context.Context, incidentID string, lastNotifiedAt time.Time, repeatCount int, escalated bool, barkMessageID string) error {
	inc, err := a.st.GetIncident(ctx, incidentID)
	if err != nil {
		return err
	}
	inc.LastNotifiedAt = &lastNotifiedAt
	inc.RepeatCount = repeatCount
	inc.Escalated = escalated
	if barkMessageID != "" {
		inc.BarkMessageID = barkMessageID
	}
	inc.UpdatedAt = lastNotifiedAt
	return a.st.UpdateIncident(ctx, inc)
}

func (a *DispatcherStoreAdapter) GetMonitorContext(ctx context.Context, monitorID string) (*domain.Monitor, *domain.Node, *domain.Group, error) {
	m, err := a.st.GetMonitor(ctx, monitorID)
	if err != nil {
		return nil, nil, nil, err
	}
	var node *domain.Node
	if m.NodeID != "" {
		if n, err := a.st.GetNode(ctx, m.NodeID); err == nil {
			node = n
		}
	}
	groupID := m.GroupID
	if groupID == "" && node != nil {
		groupID = node.GroupID
	}
	var group *domain.Group
	if groupID != "" {
		if g, err := a.st.GetGroup(ctx, groupID); err == nil {
			group = g
		}
	}
	return m, node, group, nil
}

// AuthorizeRuleOwner returns a dispatcher Authorize callback verifying the rule owner is active and has at least AccessView.
func AuthorizeRuleOwner(st *store.Store) func(ctx context.Context, ruleOwnerID string, m *domain.Monitor) bool {
	return func(ctx context.Context, ruleOwnerID string, m *domain.Monitor) bool {
		if ruleOwnerID == "" || m == nil {
			return false
		}
		user, err := st.GetUserByID(ctx, ruleOwnerID)
		if err != nil || !user.Active {
			return false
		}
		level, err := st.EffectiveAccess(ctx, user, domain.ResourceMonitor, m.ID)
		return err == nil && level.Satisfies(domain.AccessView)
	}
}

// AlertEmitterAdapter bridges scheduler.AlertEmitter to *dispatcher.Dispatcher.
type AlertEmitterAdapter struct {
	disp *dispatcher.Dispatcher
	st   *store.Store
}

// NewAlertEmitterAdapter constructs a scheduler.AlertEmitter adapter.
func NewAlertEmitterAdapter(disp *dispatcher.Dispatcher, st *store.Store) *AlertEmitterAdapter {
	return &AlertEmitterAdapter{disp: disp, st: st}
}

func (e *AlertEmitterAdapter) OnAlertEvent(ctx context.Context, monitor *domain.Monitor, incident *domain.Incident, eventType domain.AlertEventType, res probe.Result, summary string, now time.Time) {
	if e.disp == nil || monitor == nil {
		return
	}
	var node *domain.Node
	if monitor.NodeID != "" {
		if n, err := e.st.GetNode(ctx, monitor.NodeID); err == nil {
			node = n
		}
	}
	var group *domain.Group
	groupID := monitor.GroupID
	if groupID == "" && node != nil {
		groupID = node.GroupID
	}
	if groupID != "" {
		if g, err := e.st.GetGroup(ctx, groupID); err == nil {
			group = g
		}
	}
	errMsg := res.ErrorMsg
	if errMsg == "" && summary != "" {
		errMsg = summary
	}
	ev := dispatcher.Event{
		Type:        eventType,
		Monitor:     monitor,
		Node:        node,
		Group:       group,
		Incident:    incident,
		Status:      monitor.Status,
		Error:       errMsg,
		LatencyMS:   res.LatencyMS,
		StatusCode:  res.StatusCode,
		TLSDaysLeft: res.TLSDaysLeft,
		Timestamp:   now,
		Result: &domain.CheckResult{
			MonitorID:  monitor.ID,
			Status:     monitor.Status,
			LatencyMS:  res.LatencyMS,
			StatusCode: res.StatusCode,
			Timing:     res.Timing,
			Meta:       res.Meta,
			ErrorMsg:   errMsg,
			CheckedAt:  now,
		},
	}
	if res.Meta != nil {
		if win, ok := res.Meta["maintenance_window"].(string); ok && win != "" {
			_ = e.disp.DispatchMaintenanceSuppressed(ctx, ev, win)
			return
		}
	}
	_ = e.disp.Dispatch(ctx, ev)
}

func (e *AlertEmitterAdapter) OnOpenIncidentsTick(ctx context.Context, openIncidents []domain.Incident, _ time.Time) {
	if e.disp == nil {
		return
	}
	_ = e.disp.ProcessEscalationsAndRepeats(ctx, openIncidents)
}

var (
	_ scheduler.Store        = (*SchedulerStoreAdapter)(nil)
	_ scheduler.AlertEmitter = (*AlertEmitterAdapter)(nil)
	_ dispatcher.Store       = (*DispatcherStoreAdapter)(nil)
)
