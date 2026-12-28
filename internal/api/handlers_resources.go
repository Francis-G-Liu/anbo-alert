package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"anbo-alert/internal/crypto"
	"anbo-alert/internal/domain"
	"anbo-alert/internal/store"
)

func (s *Server) handleDashboardSummary(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	sum, err := s.store.GetDashboardSummaryForUser(r.Context(), u)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	WriteJSON(w, http.StatusOK, sum)
}

func (s *Server) handleSSEStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		WriteProblem(w, r, http.StatusInternalServerError, "sse_unsupported", "Internal Server Error", "streaming unsupported")
		return
	}
	u := CurrentUser(r)
	var sinceID int64
	if raw := strings.TrimSpace(r.URL.Query().Get("since_id")); raw != "" {
		sinceID, _ = strconv.ParseInt(raw, 10, 64)
	}
	if last := strings.TrimSpace(r.Header.Get("Last-Event-ID")); last != "" && sinceID == 0 {
		sinceID, _ = strconv.ParseInt(last, 10, 64)
	}

	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	filter := func(ev domain.SSEEvent) bool {
		if u.Role == domain.RoleAdmin {
			return true
		}
		if ev.OwnerID == u.ID {
			return true
		}
		if ev.MonitorID != "" {
			lvl, err := s.store.EffectiveAccess(r.Context(), u, domain.ResourceMonitor, ev.MonitorID)
			return err == nil && lvl.Satisfies(domain.AccessView)
		}
		if ev.NodeID != "" {
			lvl, err := s.store.EffectiveAccess(r.Context(), u, domain.ResourceNode, ev.NodeID)
			return err == nil && lvl.Satisfies(domain.AccessView)
		}
		if ev.GroupID != "" {
			lvl, err := s.store.EffectiveAccess(r.Context(), u, domain.ResourceGroup, ev.GroupID)
			return err == nil && lvl.Satisfies(domain.AccessView)
		}
		return false
	}

	ch, unsub := s.hub.Subscribe(r.Context(), sinceID, filter)
	defer unsub()

	_, _ = fmt.Fprintf(w, ": connected last_id=%d\n\n", s.hub.LastID())
	flusher.Flush()

	heartbeat := time.NewTicker(20 * time.Second)
	defer heartbeat.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-heartbeat.C:
			_, _ = fmt.Fprintf(w, ": ping\n\n")
			flusher.Flush()
		case ev, ok := <-ch:
			if !ok {
				return
			}
			data, err := json.Marshal(ev)
			if err != nil {
				continue
			}
			_, _ = fmt.Fprintf(w, "id: %d\nevent: %s\ndata: %s\n\n", ev.ID, ev.Type, data)
			flusher.Flush()
		}
	}
}

// --- Groups ---

func (s *Server) handleListGroups(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	items, err := s.store.ListGroupsForUser(r.Context(), u)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

type groupRequest struct {
	Name        *string `json:"name"`
	Color       *string `json:"color"`
	Description *string `json:"description"`
	SortOrder   *int    `json:"sort_order"`
	Shared      *bool   `json:"shared"`
}

func (s *Server) handleCreateGroup(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	if !domain.HasPermission(u.Role, u.Permissions, domain.PermGroupsCreate) {
		WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "missing permission: groups.create")
		return
	}
	var req groupRequest
	if err := DecodeJSON(w, r, &req); err != nil || req.Name == nil || strings.TrimSpace(*req.Name) == "" {
		WriteProblem(w, r, http.StatusBadRequest, "invalid_input", "Bad Request", "group name is required")
		return
	}
	if u.Role != domain.RoleAdmin && u.Quota.MaxGroups > 0 {
		cnt, _ := s.store.CountUserResources(r.Context(), u.ID)
		if cnt != nil && cnt.Groups >= u.Quota.MaxGroups {
			WriteDomainError(w, r, fmt.Errorf("%w: max_groups=%d", domain.ErrQuotaExceeded, u.Quota.MaxGroups))
			return
		}
	}
	now := time.Now().UTC()
	g := &domain.Group{
		ID:        uuid.NewString(),
		OwnerID:   u.ID,
		Name:      strings.TrimSpace(*req.Name),
		Color:     "#3B82F6",
		MyAccess:  domain.AccessManage,
		CreatedAt: now,
		UpdatedAt: now,
	}
	if req.Color != nil {
		g.Color = strings.TrimSpace(*req.Color)
	}
	if req.Description != nil {
		g.Description = strings.TrimSpace(*req.Description)
	}
	if req.SortOrder != nil {
		g.SortOrder = *req.SortOrder
	}
	if req.Shared != nil && u.Role == domain.RoleAdmin {
		g.Shared = *req.Shared
	}
	if err := s.store.CreateGroup(r.Context(), g); err != nil {
		WriteDomainError(w, r, err)
		return
	}
	s.audit(r, "group.created", "group", g.ID, map[string]any{"name": g.Name})
	WriteJSON(w, http.StatusCreated, g)
}

func (s *Server) handleGetGroup(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	id := chi.URLParam(r, "id")
	lvl, err := s.store.EffectiveAccess(r.Context(), u, domain.ResourceGroup, id)
	if err != nil || !lvl.Satisfies(domain.AccessView) {
		WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "no view access to group")
		return
	}
	g, err := s.store.GetGroup(r.Context(), id)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	g.MyAccess = lvl
	WriteJSON(w, http.StatusOK, g)
}

func (s *Server) handleUpdateGroup(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	id := chi.URLParam(r, "id")
	lvl, err := s.store.EffectiveAccess(r.Context(), u, domain.ResourceGroup, id)
	if err != nil || !lvl.Satisfies(domain.AccessManage) {
		WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "manage access required for group")
		return
	}
	g, err := s.store.GetGroup(r.Context(), id)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	var req groupRequest
	if err := DecodeJSON(w, r, &req); err != nil {
		WriteProblem(w, r, http.StatusBadRequest, "invalid_json", "Bad Request", err.Error())
		return
	}
	if req.Name != nil && strings.TrimSpace(*req.Name) != "" {
		g.Name = strings.TrimSpace(*req.Name)
	}
	if req.Color != nil {
		g.Color = strings.TrimSpace(*req.Color)
	}
	if req.Description != nil {
		g.Description = strings.TrimSpace(*req.Description)
	}
	if req.SortOrder != nil {
		g.SortOrder = *req.SortOrder
	}
	if req.Shared != nil && u.Role == domain.RoleAdmin {
		g.Shared = *req.Shared
	}
	g.UpdatedAt = time.Now().UTC()
	if err := s.store.UpdateGroup(r.Context(), g); err != nil {
		WriteDomainError(w, r, err)
		return
	}
	g.MyAccess = lvl
	s.audit(r, "group.updated", "group", g.ID, map[string]any{"name": g.Name})
	WriteJSON(w, http.StatusOK, g)
}

func (s *Server) handleDeleteGroup(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	id := chi.URLParam(r, "id")
	lvl, err := s.store.EffectiveAccess(r.Context(), u, domain.ResourceGroup, id)
	if err != nil || !lvl.Satisfies(domain.AccessManage) {
		WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "manage access required for group")
		return
	}
	if err := s.store.DeleteGroup(r.Context(), id); err != nil {
		WriteDomainError(w, r, err)
		return
	}
	s.audit(r, "group.deleted", "group", id, nil)
	WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// --- Nodes ---

func (s *Server) handleListNodes(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	items, err := s.store.ListNodesForUser(r.Context(), u, strings.TrimSpace(r.URL.Query().Get("group_id")))
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

type nodeRequest struct {
	GroupID     *string            `json:"group_id"`
	Name        *string            `json:"name"`
	Host        *string            `json:"host"`
	Region      *string            `json:"region"`
	Tags        []string           `json:"tags"`
	Description *string            `json:"description"`
	Metadata    map[string]string  `json:"metadata"`
	Shared      *bool              `json:"shared"`
}

func (s *Server) handleCreateNode(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	if !domain.HasPermission(u.Role, u.Permissions, domain.PermNodesCreate) {
		WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "missing permission: nodes.create")
		return
	}
	var req nodeRequest
	if err := DecodeJSON(w, r, &req); err != nil || req.Name == nil || strings.TrimSpace(*req.Name) == "" {
		WriteProblem(w, r, http.StatusBadRequest, "invalid_input", "Bad Request", "node name is required")
		return
	}
	if u.Role != domain.RoleAdmin && u.Quota.MaxNodes > 0 {
		cnt, _ := s.store.CountUserResources(r.Context(), u.ID)
		if cnt != nil && cnt.Nodes >= u.Quota.MaxNodes {
			WriteDomainError(w, r, fmt.Errorf("%w: max_nodes=%d", domain.ErrQuotaExceeded, u.Quota.MaxNodes))
			return
		}
	}
	if req.GroupID != nil && *req.GroupID != "" {
		lvl, err := s.store.EffectiveAccess(r.Context(), u, domain.ResourceGroup, *req.GroupID)
		if err != nil || !lvl.Satisfies(domain.AccessOperate) {
			WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "no access to target group")
			return
		}
	}
	now := time.Now().UTC()
	n := &domain.Node{
		ID:            uuid.NewString(),
		OwnerID:       u.ID,
		Name:          strings.TrimSpace(*req.Name),
		Tags:          req.Tags,
		Metadata:      req.Metadata,
		DerivedStatus: domain.StatusPending,
		MyAccess:      domain.AccessManage,
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	if req.GroupID != nil {
		n.GroupID = strings.TrimSpace(*req.GroupID)
	}
	if req.Host != nil {
		n.Host = strings.TrimSpace(*req.Host)
	}
	if req.Region != nil {
		n.Region = strings.TrimSpace(*req.Region)
	}
	if req.Description != nil {
		n.Description = strings.TrimSpace(*req.Description)
	}
	if req.Shared != nil && u.Role == domain.RoleAdmin {
		n.Shared = *req.Shared
	}
	if err := s.store.CreateNode(r.Context(), n); err != nil {
		WriteDomainError(w, r, err)
		return
	}
	s.audit(r, "node.created", "node", n.ID, map[string]any{"name": n.Name, "host": n.Host})
	WriteJSON(w, http.StatusCreated, n)
}

func (s *Server) handleGetNode(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	id := chi.URLParam(r, "id")
	lvl, err := s.store.EffectiveAccess(r.Context(), u, domain.ResourceNode, id)
	if err != nil || !lvl.Satisfies(domain.AccessView) {
		WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "no view access to node")
		return
	}
	n, err := s.store.GetNode(r.Context(), id)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	n.MyAccess = lvl
	WriteJSON(w, http.StatusOK, n)
}

func (s *Server) handleUpdateNode(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	id := chi.URLParam(r, "id")
	lvl, err := s.store.EffectiveAccess(r.Context(), u, domain.ResourceNode, id)
	if err != nil || !lvl.Satisfies(domain.AccessManage) {
		WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "manage access required for node")
		return
	}
	n, err := s.store.GetNode(r.Context(), id)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	var req nodeRequest
	if err := DecodeJSON(w, r, &req); err != nil {
		WriteProblem(w, r, http.StatusBadRequest, "invalid_json", "Bad Request", err.Error())
		return
	}
	if req.GroupID != nil {
		n.GroupID = strings.TrimSpace(*req.GroupID)
	}
	if req.Name != nil && strings.TrimSpace(*req.Name) != "" {
		n.Name = strings.TrimSpace(*req.Name)
	}
	if req.Host != nil {
		n.Host = strings.TrimSpace(*req.Host)
	}
	if req.Region != nil {
		n.Region = strings.TrimSpace(*req.Region)
	}
	if req.Tags != nil {
		n.Tags = req.Tags
	}
	if req.Description != nil {
		n.Description = strings.TrimSpace(*req.Description)
	}
	if req.Metadata != nil {
		n.Metadata = req.Metadata
	}
	if req.Shared != nil && u.Role == domain.RoleAdmin {
		n.Shared = *req.Shared
	}
	n.UpdatedAt = time.Now().UTC()
	if err := s.store.UpdateNode(r.Context(), n); err != nil {
		WriteDomainError(w, r, err)
		return
	}
	n.MyAccess = lvl
	s.audit(r, "node.updated", "node", n.ID, map[string]any{"name": n.Name})
	WriteJSON(w, http.StatusOK, n)
}

func (s *Server) handleDeleteNode(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	id := chi.URLParam(r, "id")
	lvl, err := s.store.EffectiveAccess(r.Context(), u, domain.ResourceNode, id)
	if err != nil || !lvl.Satisfies(domain.AccessManage) {
		WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "manage access required for node")
		return
	}
	if err := s.store.DeleteNode(r.Context(), id); err != nil {
		WriteDomainError(w, r, err)
		return
	}
	s.sched.NotifyReload()
	s.audit(r, "node.deleted", "node", id, nil)
	WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleListNodeMonitors(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	id := chi.URLParam(r, "id")
	items, err := s.store.ListMonitorsForUser(r.Context(), u, store.MonitorFilter{NodeID: id})
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	for _, m := range items {
		m.Config = RedactMonitorConfig(m.Config)
	}
	WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleSetNodePaused(paused bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u := CurrentUser(r)
		id := chi.URLParam(r, "id")
		lvl, err := s.store.EffectiveAccess(r.Context(), u, domain.ResourceNode, id)
		if err != nil || !lvl.Satisfies(domain.AccessOperate) {
			WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "operate access required for node")
			return
		}
		monitors, err := s.store.ListMonitorsByNode(r.Context(), id)
		if err != nil {
			WriteDomainError(w, r, err)
			return
		}
		count := 0
		for _, m := range monitors {
			m.Enabled = !paused
			if paused {
				m.Status = domain.StatusPaused
			} else {
				m.Status = domain.StatusPending
			}
			m.UpdatedAt = time.Now().UTC()
			if err := s.store.UpdateMonitor(r.Context(), m); err == nil {
				_ = s.store.UpdateMonitorState(r.Context(), m.ID, store.MonitorStateUpdate{Status: m.Status})
				count++
			}
		}
		_, _ = s.store.RecalculateNodeStatus(r.Context(), id)
		s.sched.NotifyReload()
		action := "node.resumed"
		if paused {
			action = "node.paused"
		}
		s.audit(r, action, "node", id, map[string]any{"affected_monitors": count})
		WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "affected_monitors": count})
	}
}

// --- Monitors ---

func (s *Server) handleListMonitors(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	q := r.URL.Query()
	filter := store.MonitorFilter{
		GroupID: strings.TrimSpace(q.Get("group_id")),
		NodeID:  strings.TrimSpace(q.Get("node_id")),
		Type:    domain.MonitorType(strings.TrimSpace(q.Get("type"))),
		Status:  domain.MonitorStatus(strings.TrimSpace(q.Get("status"))),
		Tag:     strings.TrimSpace(q.Get("tag")),
		Query:   strings.TrimSpace(q.Get("q")),
	}
	if en := strings.TrimSpace(q.Get("enabled")); en != "" {
		b := en == "true" || en == "1"
		filter.Enabled = &b
	}
	items, err := s.store.ListMonitorsForUser(r.Context(), u, filter)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	for _, m := range items {
		m.Config = RedactMonitorConfig(m.Config)
	}
	WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

type monitorRequest struct {
	NodeID            *string             `json:"node_id"`
	GroupID           *string             `json:"group_id"`
	Name              *string             `json:"name"`
	Type              *domain.MonitorType `json:"type"`
	Config            json.RawMessage     `json:"config"`
	IntervalSec       *int                `json:"interval_sec"`
	RetryIntervalSec  *int                `json:"retry_interval_sec"`
	MaxRetries        *int                `json:"max_retries"`
	RecoveryThreshold *int                `json:"recovery_threshold"`
	TimeoutMS         *int                `json:"timeout_ms"`
	LatencyWarnMS     *int                `json:"latency_warn_ms"`
	TLSWarnDays       *int                `json:"tls_warn_days"`
	GracePeriodSec    *int                `json:"grace_period_sec"`
	Enabled           *bool               `json:"enabled"`
	Shared            *bool               `json:"shared"`
	Tags              []string            `json:"tags"`
	Description       *string             `json:"description"`
}

func (s *Server) handleCreateMonitor(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	if !domain.HasPermission(u.Role, u.Permissions, domain.PermMonitorsCreate) {
		WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "missing permission: monitors.create")
		return
	}
	var req monitorRequest
	if err := DecodeJSON(w, r, &req); err != nil {
		WriteProblem(w, r, http.StatusBadRequest, "invalid_json", "Bad Request", err.Error())
		return
	}
	if req.Name == nil || strings.TrimSpace(*req.Name) == "" || req.Type == nil || !req.Type.Valid() {
		WriteProblem(w, r, http.StatusBadRequest, "invalid_input", "Bad Request", "valid name and monitor type are required")
		return
	}
	if *req.Type == domain.TypeDocker && !domain.HasPermission(u.Role, u.Permissions, domain.PermMonitorsDocker) {
		WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "missing permission: monitors.docker")
		return
	}
	if *req.Type == domain.TypeSNMP && !domain.HasPermission(u.Role, u.Permissions, domain.PermMonitorsSNMP) {
		WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "missing permission: monitors.snmp")
		return
	}
	if *req.Type == domain.TypeClashProxy && !domain.HasPermission(u.Role, u.Permissions, domain.PermClashManage) {
		WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "missing permission: clash.manage")
		return
	}
	if u.Role != domain.RoleAdmin && u.Quota.MaxMonitors > 0 {
		cnt, _ := s.store.CountUserResources(r.Context(), u.ID)
		if cnt != nil && cnt.Monitors >= u.Quota.MaxMonitors {
			WriteDomainError(w, r, fmt.Errorf("%w: max_monitors=%d", domain.ErrQuotaExceeded, u.Quota.MaxMonitors))
			return
		}
	}
	if len(req.Config) == 0 {
		req.Config = json.RawMessage(`{}`)
	}
	if err := s.registry.Validate(*req.Type, req.Config); err != nil {
		WriteDomainError(w, r, err)
		return
	}

	minInterval := s.cfg.MinIntervalSec
	if u.Role != domain.RoleAdmin && u.Quota.MinIntervalSec > minInterval {
		minInterval = u.Quota.MinIntervalSec
	}
	interval := 60
	if req.IntervalSec != nil {
		interval = *req.IntervalSec
	}
	if interval < minInterval {
		interval = minInterval
	}

	now := time.Now().UTC()
	m := &domain.Monitor{
		ID:                uuid.NewString(),
		OwnerID:           u.ID,
		Name:              strings.TrimSpace(*req.Name),
		Type:              *req.Type,
		Config:            req.Config,
		IntervalSec:       interval,
		RetryIntervalSec:  15,
		MaxRetries:        3,
		RecoveryThreshold: 2,
		TimeoutMS:         int(s.cfg.DefaultTimeout.Milliseconds()),
		TLSWarnDays:       14,
		GracePeriodSec:    60,
		Enabled:           true,
		Tags:              req.Tags,
		Status:            domain.StatusPending,
		MyAccess:          domain.AccessManage,
		CreatedAt:         now,
		UpdatedAt:         now,
	}
	if req.NodeID != nil && *req.NodeID != "" {
		lvl, err := s.store.EffectiveAccess(r.Context(), u, domain.ResourceNode, *req.NodeID)
		if err != nil || !lvl.Satisfies(domain.AccessOperate) {
			WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "no operate access to target node")
			return
		}
		m.NodeID = strings.TrimSpace(*req.NodeID)
	}
	if req.GroupID != nil && *req.GroupID != "" {
		lvl, err := s.store.EffectiveAccess(r.Context(), u, domain.ResourceGroup, *req.GroupID)
		if err != nil || !lvl.Satisfies(domain.AccessOperate) {
			WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "no operate access to target group")
			return
		}
		m.GroupID = strings.TrimSpace(*req.GroupID)
	}
	if req.RetryIntervalSec != nil && *req.RetryIntervalSec >= 5 {
		m.RetryIntervalSec = *req.RetryIntervalSec
	}
	if req.MaxRetries != nil && *req.MaxRetries >= 1 {
		m.MaxRetries = *req.MaxRetries
	}
	if req.RecoveryThreshold != nil && *req.RecoveryThreshold >= 1 {
		m.RecoveryThreshold = *req.RecoveryThreshold
	}
	if req.TimeoutMS != nil && *req.TimeoutMS >= 500 {
		m.TimeoutMS = *req.TimeoutMS
	}
	if req.LatencyWarnMS != nil && *req.LatencyWarnMS >= 0 {
		m.LatencyWarnMS = *req.LatencyWarnMS
	}
	if req.TLSWarnDays != nil && *req.TLSWarnDays >= 0 {
		m.TLSWarnDays = *req.TLSWarnDays
	}
	if req.GracePeriodSec != nil && *req.GracePeriodSec >= 0 {
		m.GracePeriodSec = *req.GracePeriodSec
	}
	if req.Enabled != nil {
		m.Enabled = *req.Enabled
		if !m.Enabled {
			m.Status = domain.StatusPaused
		}
	}
	if req.Shared != nil && u.Role == domain.RoleAdmin {
		m.Shared = *req.Shared
	}
	if req.Description != nil {
		m.Description = strings.TrimSpace(*req.Description)
	}

	var plainHeartbeatToken string
	if m.Type == domain.TypeHeartbeat {
		tok, err := crypto.RandomToken(24)
		if err != nil {
			WriteDomainError(w, r, err)
			return
		}
		plainHeartbeatToken = "hb_" + tok
		m.HeartbeatTokenHash = crypto.SHA256Hex(plainHeartbeatToken)
		m.HeartbeatMasked = crypto.MaskSecret(plainHeartbeatToken)
	}

	if err := s.store.CreateMonitor(r.Context(), m); err != nil {
		WriteDomainError(w, r, err)
		return
	}
	if m.NodeID != "" {
		_, _ = s.store.RecalculateNodeStatus(r.Context(), m.NodeID)
	}
	s.sched.NotifyReload()
	s.audit(r, "monitor.created", "monitor", m.ID, map[string]any{"name": m.Name, "type": m.Type})

	m.Config = RedactMonitorConfig(m.Config)
	if plainHeartbeatToken != "" {
		WriteJSON(w, http.StatusCreated, map[string]any{
			"monitor":         m,
			"heartbeat_token": plainHeartbeatToken,
			"heartbeat_url":   s.cfg.PublicBaseURL + "/api/v1/heartbeat/" + plainHeartbeatToken,
		})
		return
	}
	WriteJSON(w, http.StatusCreated, m)
}

func (s *Server) handleGetMonitor(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	id := chi.URLParam(r, "id")
	lvl, err := s.store.EffectiveAccess(r.Context(), u, domain.ResourceMonitor, id)
	if err != nil || !lvl.Satisfies(domain.AccessView) {
		WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "no view access to monitor")
		return
	}
	m, err := s.store.GetMonitor(r.Context(), id)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	m.MyAccess = lvl
	m.Config = RedactMonitorConfig(m.Config)
	WriteJSON(w, http.StatusOK, m)
}

func (s *Server) handleUpdateMonitor(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	id := chi.URLParam(r, "id")
	lvl, err := s.store.EffectiveAccess(r.Context(), u, domain.ResourceMonitor, id)
	if err != nil || !lvl.Satisfies(domain.AccessManage) {
		WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "manage access required for monitor")
		return
	}
	m, err := s.store.GetMonitor(r.Context(), id)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	oldNodeID := m.NodeID
	var req monitorRequest
	if err := DecodeJSON(w, r, &req); err != nil {
		WriteProblem(w, r, http.StatusBadRequest, "invalid_json", "Bad Request", err.Error())
		return
	}
	if req.NodeID != nil {
		m.NodeID = strings.TrimSpace(*req.NodeID)
	}
	if req.GroupID != nil {
		m.GroupID = strings.TrimSpace(*req.GroupID)
	}
	if req.Name != nil && strings.TrimSpace(*req.Name) != "" {
		m.Name = strings.TrimSpace(*req.Name)
	}
	if len(req.Config) > 0 {
		merged := MergePreservingMaskedSecrets(m.Config, req.Config)
		if err := s.registry.Validate(m.Type, merged); err != nil {
			WriteDomainError(w, r, err)
			return
		}
		m.Config = merged
	}
	minInterval := s.cfg.MinIntervalSec
	if u.Role != domain.RoleAdmin && u.Quota.MinIntervalSec > minInterval {
		minInterval = u.Quota.MinIntervalSec
	}
	if req.IntervalSec != nil {
		if *req.IntervalSec < minInterval {
			m.IntervalSec = minInterval
		} else {
			m.IntervalSec = *req.IntervalSec
		}
	}
	if req.RetryIntervalSec != nil && *req.RetryIntervalSec >= 5 {
		m.RetryIntervalSec = *req.RetryIntervalSec
	}
	if req.MaxRetries != nil && *req.MaxRetries >= 1 {
		m.MaxRetries = *req.MaxRetries
	}
	if req.RecoveryThreshold != nil && *req.RecoveryThreshold >= 1 {
		m.RecoveryThreshold = *req.RecoveryThreshold
	}
	if req.TimeoutMS != nil && *req.TimeoutMS >= 500 {
		m.TimeoutMS = *req.TimeoutMS
	}
	if req.LatencyWarnMS != nil && *req.LatencyWarnMS >= 0 {
		m.LatencyWarnMS = *req.LatencyWarnMS
	}
	if req.TLSWarnDays != nil && *req.TLSWarnDays >= 0 {
		m.TLSWarnDays = *req.TLSWarnDays
	}
	if req.GracePeriodSec != nil && *req.GracePeriodSec >= 0 {
		m.GracePeriodSec = *req.GracePeriodSec
	}
	if req.Tags != nil {
		m.Tags = req.Tags
	}
	if req.Description != nil {
		m.Description = strings.TrimSpace(*req.Description)
	}
	if req.Enabled != nil {
		m.Enabled = *req.Enabled
		if !m.Enabled {
			m.Status = domain.StatusPaused
		} else if m.Status == domain.StatusPaused {
			m.Status = domain.StatusPending
		}
	}
	if req.Shared != nil && u.Role == domain.RoleAdmin {
		m.Shared = *req.Shared
	}
	m.UpdatedAt = time.Now().UTC()
	if err := s.store.UpdateMonitor(r.Context(), m); err != nil {
		WriteDomainError(w, r, err)
		return
	}
	_ = s.store.UpdateMonitorState(r.Context(), m.ID, store.MonitorStateUpdate{Status: m.Status})
	if oldNodeID != "" {
		_, _ = s.store.RecalculateNodeStatus(r.Context(), oldNodeID)
	}
	if m.NodeID != "" && m.NodeID != oldNodeID {
		_, _ = s.store.RecalculateNodeStatus(r.Context(), m.NodeID)
	}
	s.sched.NotifyReload()
	s.audit(r, "monitor.updated", "monitor", m.ID, map[string]any{"name": m.Name})
	m.MyAccess = lvl
	m.Config = RedactMonitorConfig(m.Config)
	WriteJSON(w, http.StatusOK, m)
}

func (s *Server) handleDeleteMonitor(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	id := chi.URLParam(r, "id")
	lvl, err := s.store.EffectiveAccess(r.Context(), u, domain.ResourceMonitor, id)
	if err != nil || !lvl.Satisfies(domain.AccessManage) {
		WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "manage access required for monitor")
		return
	}
	m, _ := s.store.GetMonitor(r.Context(), id)
	if err := s.store.DeleteMonitor(r.Context(), id); err != nil {
		WriteDomainError(w, r, err)
		return
	}
	if m != nil && m.NodeID != "" {
		_, _ = s.store.RecalculateNodeStatus(r.Context(), m.NodeID)
	}
	s.sched.NotifyReload()
	s.audit(r, "monitor.deleted", "monitor", id, nil)
	WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleSetMonitorPaused(paused bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u := CurrentUser(r)
		id := chi.URLParam(r, "id")
		lvl, err := s.store.EffectiveAccess(r.Context(), u, domain.ResourceMonitor, id)
		if err != nil || !lvl.Satisfies(domain.AccessOperate) {
			WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "operate access required for monitor")
			return
		}
		m, err := s.store.GetMonitor(r.Context(), id)
		if err != nil {
			WriteDomainError(w, r, err)
			return
		}
		m.Enabled = !paused
		if paused {
			m.Status = domain.StatusPaused
		} else {
			m.Status = domain.StatusPending
		}
		m.UpdatedAt = time.Now().UTC()
		if err := s.store.UpdateMonitor(r.Context(), m); err != nil {
			WriteDomainError(w, r, err)
			return
		}
		_ = s.store.UpdateMonitorState(r.Context(), m.ID, store.MonitorStateUpdate{Status: m.Status})
		if m.NodeID != "" {
			_, _ = s.store.RecalculateNodeStatus(r.Context(), m.NodeID)
		}
		s.sched.NotifyReload()
		action := "monitor.resumed"
		if paused {
			action = "monitor.paused"
		}
		s.audit(r, action, "monitor", id, nil)
		m.MyAccess = lvl
		m.Config = RedactMonitorConfig(m.Config)
		WriteJSON(w, http.StatusOK, m)
	}
}

func (s *Server) handleCheckNow(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	id := chi.URLParam(r, "id")
	lvl, err := s.store.EffectiveAccess(r.Context(), u, domain.ResourceMonitor, id)
	if err != nil || !lvl.Satisfies(domain.AccessOperate) {
		WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "operate access required for monitor")
		return
	}
	res, err := s.sched.RunNow(r.Context(), id)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	WriteJSON(w, http.StatusOK, res)
}

func (s *Server) handleMonitorChecks(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	id := chi.URLParam(r, "id")
	lvl, err := s.store.EffectiveAccess(r.Context(), u, domain.ResourceMonitor, id)
	if err != nil || !lvl.Satisfies(domain.AccessView) {
		WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "no view access to monitor")
		return
	}
	limit, _ := ParsePagination(r, 100, 1000)
	var since, until *time.Time
	if v := r.URL.Query().Get("since"); v != "" {
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			since = &t
		}
	}
	if v := r.URL.Query().Get("until"); v != "" {
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			until = &t
		}
	}
	items, err := s.store.ListCheckResults(r.Context(), id, since, until, limit)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleMonitorMetrics(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	id := chi.URLParam(r, "id")
	lvl, err := s.store.EffectiveAccess(r.Context(), u, domain.ResourceMonitor, id)
	if err != nil || !lvl.Satisfies(domain.AccessView) {
		WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "no view access to monitor")
		return
	}
	rng := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("range")))
	if rng == "" {
		rng = "24h"
	}
	now := time.Now().UTC()
	var bucket string
	var since time.Time
	switch rng {
	case "1h":
		bucket, since = "raw", now.Add(-1*time.Hour)
	case "6h":
		bucket, since = "raw", now.Add(-6*time.Hour)
	case "24h":
		bucket, since = "hour", now.Add(-24*time.Hour)
	case "7d":
		bucket, since = "hour", now.Add(-7*24*time.Hour)
	case "30d":
		bucket, since = "day", now.Add(-30*24*time.Hour)
	case "90d":
		bucket, since = "day", now.Add(-90*24*time.Hour)
	default:
		bucket, since = "hour", now.Add(-24*time.Hour)
	}
	if bucket == "raw" {
		items, err := s.store.ListCheckResults(r.Context(), id, &since, &now, 1000)
		if err != nil {
			WriteDomainError(w, r, err)
			return
		}
		WriteJSON(w, http.StatusOK, map[string]any{"range": rng, "bucket_type": "raw", "items": items})
		return
	}
	rollups, err := s.store.ListRollups(r.Context(), id, bucket, &since, &now)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"range": rng, "bucket_type": bucket, "items": rollups})
}

func (s *Server) handleRotateHeartbeatToken(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	id := chi.URLParam(r, "id")
	lvl, err := s.store.EffectiveAccess(r.Context(), u, domain.ResourceMonitor, id)
	if err != nil || !lvl.Satisfies(domain.AccessManage) {
		WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "manage access required for monitor")
		return
	}
	m, err := s.store.GetMonitor(r.Context(), id)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	if m.Type != domain.TypeHeartbeat {
		WriteProblem(w, r, http.StatusBadRequest, "invalid_input", "Bad Request", "only heartbeat monitors have push tokens")
		return
	}
	tok, err := crypto.RandomToken(24)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	plain := "hb_" + tok
	masked := crypto.MaskSecret(plain)
	if err := s.store.RotateHeartbeatToken(r.Context(), id, crypto.SHA256Hex(plain), masked); err != nil {
		WriteDomainError(w, r, err)
		return
	}
	s.audit(r, "monitor.heartbeat_token_rotated", "monitor", id, nil)
	WriteJSON(w, http.StatusOK, map[string]any{
		"heartbeat_token":        plain,
		"heartbeat_token_masked": masked,
		"heartbeat_url":          s.cfg.PublicBaseURL + "/api/v1/heartbeat/" + plain,
	})
}

func (s *Server) handlePassiveHeartbeat(w http.ResponseWriter, r *http.Request) {
	tok := strings.TrimSpace(chi.URLParam(r, "token"))
	if tok == "" {
		WriteProblem(w, r, http.StatusBadRequest, "invalid_token", "Bad Request", "heartbeat token required")
		return
	}
	m, err := s.store.GetMonitorByHeartbeatTokenHash(r.Context(), crypto.SHA256Hex(tok))
	if err != nil {
		WriteProblem(w, r, http.StatusNotFound, "not_found", "Not Found", "unknown heartbeat token")
		return
	}
	status := domain.StatusUp
	msg := r.URL.Query().Get("msg")
	latency, _ := strconv.ParseFloat(r.URL.Query().Get("latency"), 64)
	if rawStatus := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("status"))); rawStatus != "" {
		switch rawStatus {
		case "down", "fail", "error", "0":
			status = domain.StatusDown
		case "degraded", "warn":
			status = domain.StatusDegraded
		default:
			status = domain.StatusUp
		}
	}
	if r.Method == http.MethodPost && r.Body != nil {
		var body struct {
			Status    string  `json:"status"`
			Message   string  `json:"msg"`
			LatencyMS float64 `json:"latency_ms"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&body); err == nil {
			if body.Message != "" {
				msg = body.Message
			}
			if body.LatencyMS > 0 {
				latency = body.LatencyMS
			}
			switch strings.ToLower(body.Status) {
			case "down", "fail", "error":
				status = domain.StatusDown
			case "degraded", "warn":
				status = domain.StatusDegraded
			}
		}
	}
	res, err := s.sched.RecordHeartbeat(r.Context(), m, status, latency, msg, time.Now().UTC())
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "status": res.Status, "checked_at": res.CheckedAt})
}

// --- Incidents ---

func (s *Server) handleListIncidents(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	q := r.URL.Query()
	limit, offset := ParsePagination(r, 50, 200)
	items, err := s.store.ListIncidentsForUser(r.Context(), u, store.IncidentFilter{
		MonitorID: strings.TrimSpace(q.Get("monitor_id")),
		NodeID:    strings.TrimSpace(q.Get("node_id")),
		State:     domain.IncidentState(strings.TrimSpace(q.Get("state"))),
		Limit:     limit,
		Offset:    offset,
	})
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	WriteJSON(w, http.StatusOK, PageResponse[*domain.Incident]{Items: items, Total: len(items), Limit: limit, Offset: offset})
}

func (s *Server) handleGetIncident(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	id := chi.URLParam(r, "id")
	inc, err := s.store.GetIncident(r.Context(), id)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	lvl, err := s.store.EffectiveAccess(r.Context(), u, domain.ResourceMonitor, inc.MonitorID)
	if err != nil || !lvl.Satisfies(domain.AccessView) {
		WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "no view access to incident")
		return
	}
	WriteJSON(w, http.StatusOK, inc)
}

func (s *Server) handleAckIncident(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	id := chi.URLParam(r, "id")
	inc, err := s.store.GetIncident(r.Context(), id)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	lvl, err := s.store.EffectiveAccess(r.Context(), u, domain.ResourceMonitor, inc.MonitorID)
	if err != nil || !lvl.Satisfies(domain.AccessOperate) {
		WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "operate access required to acknowledge incident")
		return
	}
	if err := s.store.AckIncident(r.Context(), id, u.ID, time.Now().UTC()); err != nil {
		WriteDomainError(w, r, err)
		return
	}
	updated, _ := s.store.GetIncident(r.Context(), id)
	if updated != nil {
		s.hub.Publish(domain.SSEEvent{
			Type:      "incident.updated",
			OwnerID:   updated.OwnerID,
			NodeID:    updated.NodeID,
			MonitorID: updated.MonitorID,
			Payload:   map[string]any{"incident": updated},
		})
	}
	s.audit(r, "incident.acknowledged", "incident", id, nil)
	WriteJSON(w, http.StatusOK, updated)
}

func (s *Server) handleResolveIncident(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	id := chi.URLParam(r, "id")
	inc, err := s.store.GetIncident(r.Context(), id)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	lvl, err := s.store.EffectiveAccess(r.Context(), u, domain.ResourceMonitor, inc.MonitorID)
	if err != nil || !lvl.Satisfies(domain.AccessOperate) {
		WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "operate access required to resolve incident")
		return
	}
	if err := s.store.ResolveIncident(r.Context(), id, time.Now().UTC()); err != nil {
		WriteDomainError(w, r, err)
		return
	}
	updated, _ := s.store.GetIncident(r.Context(), id)
	if updated != nil {
		s.hub.Publish(domain.SSEEvent{
			Type:      "incident.updated",
			OwnerID:   updated.OwnerID,
			NodeID:    updated.NodeID,
			MonitorID: updated.MonitorID,
			Payload:   map[string]any{"incident": updated},
		})
	}
	s.audit(r, "incident.resolved", "incident", id, nil)
	WriteJSON(w, http.StatusOK, updated)
}

func (s *Server) handleIncidentNotifications(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	id := chi.URLParam(r, "id")
	inc, err := s.store.GetIncident(r.Context(), id)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	lvl, err := s.store.EffectiveAccess(r.Context(), u, domain.ResourceMonitor, inc.MonitorID)
	if err != nil || !lvl.Satisfies(domain.AccessView) {
		WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "no view access to incident notifications")
		return
	}
	filter := store.NotificationLogFilter{IncidentID: id, Limit: 100}
	if u.Role != domain.RoleAdmin {
		filter.OwnerID = u.ID
	}
	items, err := s.store.ListNotificationLogs(r.Context(), filter)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	WriteJSON(w, http.StatusOK, PageResponse[*domain.NotificationLog]{Items: items, Total: len(items), Limit: 100, Offset: 0})
}

// --- Maintenance ---

func (s *Server) handleListMaintenance(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	owner := u.ID
	if u.Role == domain.RoleAdmin {
		owner = ""
	}
	items, err := s.store.ListMaintenance(r.Context(), owner)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

type maintenanceRequest struct {
	Name                  string              `json:"name"`
	Description           string              `json:"description"`
	ScopeType             domain.ResourceType `json:"scope_type"`
	ScopeID               string              `json:"scope_id"`
	StartsAt              time.Time           `json:"starts_at"`
	EndsAt                time.Time           `json:"ends_at"`
	CronExpr              string              `json:"cron_expr"`
	DurationMin           int                 `json:"duration_min"`
	Timezone              string              `json:"timezone"`
	SuppressNotifications *bool               `json:"suppress_notifications"`
	Enabled               *bool               `json:"enabled"`
}

func (s *Server) handleCreateMaintenance(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	var req maintenanceRequest
	if err := DecodeJSON(w, r, &req); err != nil {
		WriteProblem(w, r, http.StatusBadRequest, "invalid_json", "Bad Request", err.Error())
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		WriteProblem(w, r, http.StatusBadRequest, "invalid_input", "Bad Request", "name is required")
		return
	}
	if req.ScopeType == "" {
		req.ScopeType = domain.ResourceGlobal
	}
	if req.ScopeType == domain.ResourceGlobal && u.Role != domain.RoleAdmin {
		WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "admin role required for global maintenance windows")
		return
	}
	if req.ScopeType != domain.ResourceGlobal {
		lvl, err := s.store.EffectiveAccess(r.Context(), u, req.ScopeType, req.ScopeID)
		if err != nil || !lvl.Satisfies(domain.AccessOperate) {
			WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "operate access required on target scope")
			return
		}
	}
	suppress, enabled := true, true
	if req.SuppressNotifications != nil {
		suppress = *req.SuppressNotifications
	}
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	tz := req.Timezone
	if tz == "" {
		tz = u.Timezone
	}
	now := time.Now().UTC()
	mw := &domain.MaintenanceWindow{
		ID:                    uuid.NewString(),
		OwnerID:               u.ID,
		Name:                  strings.TrimSpace(req.Name),
		Description:           strings.TrimSpace(req.Description),
		ScopeType:             req.ScopeType,
		ScopeID:               strings.TrimSpace(req.ScopeID),
		StartsAt:              req.StartsAt,
		EndsAt:                req.EndsAt,
		CronExpr:              strings.TrimSpace(req.CronExpr),
		DurationMin:           req.DurationMin,
		Timezone:              tz,
		SuppressNotifications: suppress,
		Enabled:               enabled,
		CreatedAt:             now,
		UpdatedAt:             now,
	}
	if err := s.store.CreateMaintenance(r.Context(), mw); err != nil {
		WriteDomainError(w, r, err)
		return
	}
	s.audit(r, "maintenance.created", "maintenance", mw.ID, map[string]any{"name": mw.Name, "scope_type": mw.ScopeType})
	WriteJSON(w, http.StatusCreated, mw)
}

func (s *Server) handleGetMaintenance(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	mw, err := s.store.GetMaintenance(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	if mw.OwnerID != u.ID && u.Role != domain.RoleAdmin {
		WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "cannot access another user's maintenance window")
		return
	}
	WriteJSON(w, http.StatusOK, mw)
}

func (s *Server) handleUpdateMaintenance(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	id := chi.URLParam(r, "id")
	mw, err := s.store.GetMaintenance(r.Context(), id)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	if mw.OwnerID != u.ID && u.Role != domain.RoleAdmin {
		WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "cannot edit another user's maintenance window")
		return
	}
	var req maintenanceRequest
	if err := DecodeJSON(w, r, &req); err != nil {
		WriteProblem(w, r, http.StatusBadRequest, "invalid_json", "Bad Request", err.Error())
		return
	}
	if strings.TrimSpace(req.Name) != "" {
		mw.Name = strings.TrimSpace(req.Name)
	}
	if req.Description != "" {
		mw.Description = strings.TrimSpace(req.Description)
	}
	if !req.StartsAt.IsZero() {
		mw.StartsAt = req.StartsAt
	}
	if !req.EndsAt.IsZero() {
		mw.EndsAt = req.EndsAt
	}
	if req.CronExpr != "" {
		mw.CronExpr = strings.TrimSpace(req.CronExpr)
	}
	if req.DurationMin > 0 {
		mw.DurationMin = req.DurationMin
	}
	if req.Timezone != "" {
		mw.Timezone = req.Timezone
	}
	if req.SuppressNotifications != nil {
		mw.SuppressNotifications = *req.SuppressNotifications
	}
	if req.Enabled != nil {
		mw.Enabled = *req.Enabled
	}
	mw.UpdatedAt = time.Now().UTC()
	if err := s.store.UpdateMaintenance(r.Context(), mw); err != nil {
		WriteDomainError(w, r, err)
		return
	}
	s.audit(r, "maintenance.updated", "maintenance", id, nil)
	WriteJSON(w, http.StatusOK, mw)
}

func (s *Server) handleDeleteMaintenance(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	id := chi.URLParam(r, "id")
	mw, err := s.store.GetMaintenance(r.Context(), id)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	if mw.OwnerID != u.ID && u.Role != domain.RoleAdmin {
		WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "cannot delete another user's maintenance window")
		return
	}
	if err := s.store.DeleteMaintenance(r.Context(), id); err != nil {
		WriteDomainError(w, r, err)
		return
	}
	s.audit(r, "maintenance.deleted", "maintenance", id, nil)
	WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
}
