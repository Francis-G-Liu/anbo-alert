package api

import (
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"anbo-alert/internal/domain"
	"anbo-alert/internal/notify/bark"
	"anbo-alert/internal/notify/template"
	"anbo-alert/internal/store"
)

func (s *Server) handleBarkCatalog(w http.ResponseWriter, _ *http.Request) {
	WriteJSON(w, http.StatusOK, bark.Catalog())
}

func (s *Server) handleProbesCatalog(w http.ResponseWriter, _ *http.Request) {
	WriteJSON(w, http.StatusOK, map[string]any{"items": s.registry.Catalog()})
}

// --- Bark Channels ---

func (s *Server) handleListBarkChannels(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	owner := u.ID
	if u.Role == domain.RoleAdmin && r.URL.Query().Get("all") == "true" {
		owner = ""
	}
	items, err := s.store.ListBarkChannels(r.Context(), owner)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

type barkChannelRequest struct {
	Name          *string             `json:"name"`
	ServerURL     *string             `json:"server_url"`
	DeviceKeys    []string            `json:"device_keys"`
	IsSelfHosted  *bool               `json:"is_self_hosted"`
	BatchSize     *int                `json:"batch_size"`
	AuthHeaders   map[string]string   `json:"auth_headers"`
	TLSSkipVerify *bool               `json:"tls_skip_verify"`
	EncEnabled    *bool               `json:"enc_enabled"`
	EncAlgorithm  *string             `json:"enc_algorithm"`
	EncKey        *string             `json:"enc_key"`
	EncIVMode     *string             `json:"enc_iv_mode"`
	EncFixedIV    *string             `json:"enc_fixed_iv"`
	Defaults      *domain.BarkDefaults `json:"defaults"`
	TimeoutMS     *int                `json:"timeout_ms"`
	Enabled       *bool               `json:"enabled"`
}

func (s *Server) handleCreateBarkChannel(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	var req barkChannelRequest
	if err := DecodeJSON(w, r, &req); err != nil {
		WriteProblem(w, r, http.StatusBadRequest, "invalid_json", "Bad Request", err.Error())
		return
	}
	if req.Name == nil || strings.TrimSpace(*req.Name) == "" || len(req.DeviceKeys) == 0 {
		WriteProblem(w, r, http.StatusBadRequest, "invalid_input", "Bad Request", "name and at least one device_key are required")
		return
	}
	serverURL := "https://api.day.app"
	if req.ServerURL != nil && strings.TrimSpace(*req.ServerURL) != "" {
		serverURL = strings.TrimRight(strings.TrimSpace(*req.ServerURL), "/")
	}
	isSelfHosted := !strings.Contains(strings.ToLower(serverURL), "api.day.app")
	if req.IsSelfHosted != nil {
		isSelfHosted = *req.IsSelfHosted
	}
	batchSize := 10
	if isSelfHosted {
		batchSize = 100
	}
	if req.BatchSize != nil && *req.BatchSize > 0 {
		batchSize = *req.BatchSize
	}
	now := time.Now().UTC()
	ch := &domain.BarkChannel{
		ID:           uuid.NewString(),
		OwnerID:      u.ID,
		Name:         strings.TrimSpace(*req.Name),
		ServerURL:    serverURL,
		DeviceKeys:   filterNonEmpty(req.DeviceKeys),
		IsSelfHosted: isSelfHosted,
		BatchSize:    batchSize,
		AuthHeaders:  req.AuthHeaders,
		TimeoutMS:    10000,
		Enabled:      true,
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	if len(ch.DeviceKeys) == 0 {
		WriteProblem(w, r, http.StatusBadRequest, "invalid_input", "Bad Request", "at least one non-empty device_key is required")
		return
	}
	if req.TLSSkipVerify != nil {
		ch.TLSSkipVerify = *req.TLSSkipVerify
	}
	if req.EncEnabled != nil {
		ch.EncEnabled = *req.EncEnabled
	}
	if req.EncAlgorithm != nil {
		ch.EncAlgorithm = strings.TrimSpace(*req.EncAlgorithm)
	}
	if req.EncKey != nil {
		ch.EncKey = *req.EncKey
	}
	if req.EncIVMode != nil {
		ch.EncIVMode = strings.TrimSpace(*req.EncIVMode)
	}
	if req.EncFixedIV != nil {
		ch.EncFixedIV = *req.EncFixedIV
	}
	if ch.EncEnabled {
		if ch.EncIVMode == "" {
			ch.EncIVMode = "random"
		}
		if err := bark.ValidateEncryptionConfig(true, ch.EncAlgorithm, ch.EncKey, ch.EncIVMode, ch.EncFixedIV); err != nil {
			WriteProblem(w, r, http.StatusBadRequest, "invalid_encryption", "Bad Request", err.Error())
			return
		}
	}
	if req.Defaults != nil {
		ch.Defaults = *req.Defaults
	}
	if req.TimeoutMS != nil && *req.TimeoutMS >= 1000 {
		ch.TimeoutMS = *req.TimeoutMS
	}
	if req.Enabled != nil {
		ch.Enabled = *req.Enabled
	}
	if err := s.store.CreateBarkChannel(r.Context(), ch); err != nil {
		WriteDomainError(w, r, err)
		return
	}
	s.audit(r, "bark_channel.created", "bark_channel", ch.ID, map[string]any{"name": ch.Name, "encrypted": ch.EncEnabled})
	WriteJSON(w, http.StatusCreated, ch)
}

func (s *Server) handleGetBarkChannel(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	ch, err := s.store.GetBarkChannel(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	if ch.OwnerID != u.ID && u.Role != domain.RoleAdmin {
		WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "cannot view another user's Bark channel")
		return
	}
	WriteJSON(w, http.StatusOK, ch)
}

func (s *Server) handleUpdateBarkChannel(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	id := chi.URLParam(r, "id")
	ch, err := s.store.GetBarkChannel(r.Context(), id)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	if ch.OwnerID != u.ID && u.Role != domain.RoleAdmin {
		WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "cannot edit another user's Bark channel")
		return
	}
	var req barkChannelRequest
	if err := DecodeJSON(w, r, &req); err != nil {
		WriteProblem(w, r, http.StatusBadRequest, "invalid_json", "Bad Request", err.Error())
		return
	}
	if req.Name != nil && strings.TrimSpace(*req.Name) != "" {
		ch.Name = strings.TrimSpace(*req.Name)
	}
	if req.ServerURL != nil && strings.TrimSpace(*req.ServerURL) != "" {
		ch.ServerURL = strings.TrimRight(strings.TrimSpace(*req.ServerURL), "/")
	}
	if len(req.DeviceKeys) > 0 {
		ch.DeviceKeys = filterNonEmpty(req.DeviceKeys)
	}
	if req.IsSelfHosted != nil {
		ch.IsSelfHosted = *req.IsSelfHosted
	}
	if req.BatchSize != nil && *req.BatchSize > 0 {
		ch.BatchSize = *req.BatchSize
	}
	if req.AuthHeaders != nil {
		ch.AuthHeaders = req.AuthHeaders
	}
	if req.TLSSkipVerify != nil {
		ch.TLSSkipVerify = *req.TLSSkipVerify
	}
	if req.EncEnabled != nil {
		ch.EncEnabled = *req.EncEnabled
	}
	if req.EncAlgorithm != nil {
		ch.EncAlgorithm = strings.TrimSpace(*req.EncAlgorithm)
	}
	if req.EncKey != nil && !strings.HasPrefix(*req.EncKey, "****") {
		ch.EncKey = *req.EncKey
	}
	if req.EncIVMode != nil {
		ch.EncIVMode = strings.TrimSpace(*req.EncIVMode)
	}
	if req.EncFixedIV != nil && !strings.HasPrefix(*req.EncFixedIV, "****") {
		ch.EncFixedIV = *req.EncFixedIV
	}
	if ch.EncEnabled {
		if ch.EncIVMode == "" {
			ch.EncIVMode = "random"
		}
		if err := bark.ValidateEncryptionConfig(true, ch.EncAlgorithm, ch.EncKey, ch.EncIVMode, ch.EncFixedIV); err != nil {
			WriteProblem(w, r, http.StatusBadRequest, "invalid_encryption", "Bad Request", err.Error())
			return
		}
	}
	if req.Defaults != nil {
		ch.Defaults = *req.Defaults
	}
	if req.TimeoutMS != nil && *req.TimeoutMS >= 1000 {
		ch.TimeoutMS = *req.TimeoutMS
	}
	if req.Enabled != nil {
		ch.Enabled = *req.Enabled
	}
	ch.UpdatedAt = time.Now().UTC()
	if err := s.store.UpdateBarkChannel(r.Context(), ch); err != nil {
		WriteDomainError(w, r, err)
		return
	}
	s.audit(r, "bark_channel.updated", "bark_channel", id, map[string]any{"encrypted": ch.EncEnabled})
	WriteJSON(w, http.StatusOK, ch)
}

func (s *Server) handleDeleteBarkChannel(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	id := chi.URLParam(r, "id")
	ch, err := s.store.GetBarkChannel(r.Context(), id)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	if ch.OwnerID != u.ID && u.Role != domain.RoleAdmin {
		WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "cannot delete another user's Bark channel")
		return
	}
	if err := s.store.DeleteBarkChannel(r.Context(), id); err != nil {
		WriteDomainError(w, r, err)
		return
	}
	s.audit(r, "bark_channel.deleted", "bark_channel", id, nil)
	WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleTestBarkChannel(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	id := chi.URLParam(r, "id")
	ch, err := s.store.GetBarkChannel(r.Context(), id)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	if ch.OwnerID != u.ID && u.Role != domain.RoleAdmin {
		WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "cannot test another user's Bark channel")
		return
	}
	var overrides domain.BarkDefaults
	_ = DecodeJSON(w, r, &overrides)
	res := s.bark.SendTest(r.Context(), ch, overrides)
	status := "ok"
	if res.ErrorMsg != "" {
		status = "failed"
	}
	_ = s.store.UpdateBarkTestResult(r.Context(), id, status, res.ErrorMsg, time.Now().UTC())
	WriteJSON(w, http.StatusOK, map[string]any{
		"ok":              res.ErrorMsg == "",
		"http_status":     res.HTTPStatus,
		"encrypted":       res.Encrypted,
		"retryable":       res.Retryable,
		"response_body":   res.ResponseBody,
		"error_msg":       res.ErrorMsg,
		"request_summary": res.RequestSummary,
	})
}

type recallRequest struct {
	BarkMessageID string `json:"bark_message_id"`
}

func (s *Server) handleRecallBarkMessage(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	id := chi.URLParam(r, "id")
	ch, err := s.store.GetBarkChannel(r.Context(), id)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	if ch.OwnerID != u.ID && u.Role != domain.RoleAdmin {
		WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "cannot recall on another user's Bark channel")
		return
	}
	var req recallRequest
	if err := DecodeJSON(w, r, &req); err != nil || strings.TrimSpace(req.BarkMessageID) == "" {
		WriteProblem(w, r, http.StatusBadRequest, "invalid_input", "Bad Request", "bark_message_id is required")
		return
	}
	res := s.bark.Recall(r.Context(), ch, strings.TrimSpace(req.BarkMessageID))
	s.audit(r, "bark_channel.recalled", "bark_channel", id, map[string]any{"bark_message_id": req.BarkMessageID, "ok": res.ErrorMsg == ""})
	WriteJSON(w, http.StatusOK, map[string]any{
		"ok":            res.ErrorMsg == "",
		"http_status":   res.HTTPStatus,
		"response_body": res.ResponseBody,
		"error_msg":     res.ErrorMsg,
	})
}

// --- Alert Rules & Notification Logs ---

func (s *Server) handleListAlertRules(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	owner := u.ID
	if u.Role == domain.RoleAdmin && r.URL.Query().Get("all") == "true" {
		owner = ""
	}
	items, err := s.store.ListAlertRules(r.Context(), owner)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

type alertRuleRequest struct {
	Name              *string                                     `json:"name"`
	ScopeType         *domain.ResourceType                        `json:"scope_type"`
	ScopeID           *string                                     `json:"scope_id"`
	Events            []domain.AlertEventType                     `json:"events"`
	ChannelIDs        []string                                    `json:"channel_ids"`
	EventOverrides    map[domain.AlertEventType]domain.BarkDefaults `json:"event_overrides"`
	Templates         map[domain.AlertEventType]domain.AlertTemplate `json:"templates"`
	CooldownSec       *int                                        `json:"cooldown_sec"`
	RepeatIntervalSec *int                                        `json:"repeat_interval_sec"`
	MaxRepeats        *int                                        `json:"max_repeats"`
	EscalateAfterSec  *int                                        `json:"escalate_after_sec"`
	EscalateParams    *domain.BarkDefaults                        `json:"escalate_params"`
	QuietHours        *domain.QuietHours                          `json:"quiet_hours"`
	Enabled           *bool                                       `json:"enabled"`
}

func (s *Server) handleCreateAlertRule(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	var req alertRuleRequest
	if err := DecodeJSON(w, r, &req); err != nil {
		WriteProblem(w, r, http.StatusBadRequest, "invalid_json", "Bad Request", err.Error())
		return
	}
	if req.Name == nil || strings.TrimSpace(*req.Name) == "" || len(req.ChannelIDs) == 0 || len(req.Events) == 0 {
		WriteProblem(w, r, http.StatusBadRequest, "invalid_input", "Bad Request", "name, events, and channel_ids are required")
		return
	}
	scopeType := domain.ResourceGlobal
	if req.ScopeType != nil && *req.ScopeType != "" {
		scopeType = *req.ScopeType
	}
	scopeID := ""
	if req.ScopeID != nil {
		scopeID = strings.TrimSpace(*req.ScopeID)
	}
	if scopeType != domain.ResourceGlobal {
		lvl, err := s.store.EffectiveAccess(r.Context(), u, scopeType, scopeID)
		if err != nil || !lvl.Satisfies(domain.AccessView) {
			WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "no view access to target alert scope")
			return
		}
	}
	for _, cid := range req.ChannelIDs {
		ch, err := s.store.GetBarkChannel(r.Context(), cid)
		if err != nil || (ch.OwnerID != u.ID && u.Role != domain.RoleAdmin) {
			WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "invalid or unauthorized Bark channel: "+cid)
			return
		}
	}
	now := time.Now().UTC()
	rule := &domain.AlertRule{
		ID:             uuid.NewString(),
		OwnerID:        u.ID,
		Name:           strings.TrimSpace(*req.Name),
		ScopeType:      scopeType,
		ScopeID:        scopeID,
		Events:         req.Events,
		ChannelIDs:     req.ChannelIDs,
		EventOverrides: req.EventOverrides,
		Templates:      req.Templates,
		EscalateParams: req.EscalateParams,
		QuietHours:     req.QuietHours,
		Enabled:        true,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	if req.CooldownSec != nil {
		rule.CooldownSec = *req.CooldownSec
	}
	if req.RepeatIntervalSec != nil {
		rule.RepeatIntervalSec = *req.RepeatIntervalSec
	}
	if req.MaxRepeats != nil {
		rule.MaxRepeats = *req.MaxRepeats
	}
	if req.EscalateAfterSec != nil {
		rule.EscalateAfterSec = *req.EscalateAfterSec
	}
	if req.Enabled != nil {
		rule.Enabled = *req.Enabled
	}
	if err := s.store.CreateAlertRule(r.Context(), rule); err != nil {
		WriteDomainError(w, r, err)
		return
	}
	s.audit(r, "alert_rule.created", "alert_rule", rule.ID, map[string]any{"name": rule.Name})
	WriteJSON(w, http.StatusCreated, rule)
}

func (s *Server) handleGetAlertRule(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	rule, err := s.store.GetAlertRule(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	if rule.OwnerID != u.ID && u.Role != domain.RoleAdmin {
		WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "cannot access another user's alert rule")
		return
	}
	WriteJSON(w, http.StatusOK, rule)
}

func (s *Server) handleUpdateAlertRule(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	id := chi.URLParam(r, "id")
	rule, err := s.store.GetAlertRule(r.Context(), id)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	if rule.OwnerID != u.ID && u.Role != domain.RoleAdmin {
		WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "cannot edit another user's alert rule")
		return
	}
	var req alertRuleRequest
	if err := DecodeJSON(w, r, &req); err != nil {
		WriteProblem(w, r, http.StatusBadRequest, "invalid_json", "Bad Request", err.Error())
		return
	}
	if req.Name != nil && strings.TrimSpace(*req.Name) != "" {
		rule.Name = strings.TrimSpace(*req.Name)
	}
	if req.ScopeType != nil {
		rule.ScopeType = *req.ScopeType
	}
	if req.ScopeID != nil {
		rule.ScopeID = strings.TrimSpace(*req.ScopeID)
	}
	if len(req.Events) > 0 {
		rule.Events = req.Events
	}
	if len(req.ChannelIDs) > 0 {
		for _, cid := range req.ChannelIDs {
			ch, err := s.store.GetBarkChannel(r.Context(), cid)
			if err != nil || (ch.OwnerID != u.ID && u.Role != domain.RoleAdmin) {
				WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "invalid or unauthorized Bark channel: "+cid)
				return
			}
		}
		rule.ChannelIDs = req.ChannelIDs
	}
	if req.EventOverrides != nil {
		rule.EventOverrides = req.EventOverrides
	}
	if req.Templates != nil {
		rule.Templates = req.Templates
	}
	if req.CooldownSec != nil {
		rule.CooldownSec = *req.CooldownSec
	}
	if req.RepeatIntervalSec != nil {
		rule.RepeatIntervalSec = *req.RepeatIntervalSec
	}
	if req.MaxRepeats != nil {
		rule.MaxRepeats = *req.MaxRepeats
	}
	if req.EscalateAfterSec != nil {
		rule.EscalateAfterSec = *req.EscalateAfterSec
	}
	if req.EscalateParams != nil {
		rule.EscalateParams = req.EscalateParams
	}
	if req.QuietHours != nil {
		rule.QuietHours = req.QuietHours
	}
	if req.Enabled != nil {
		rule.Enabled = *req.Enabled
	}
	rule.UpdatedAt = time.Now().UTC()
	if err := s.store.UpdateAlertRule(r.Context(), rule); err != nil {
		WriteDomainError(w, r, err)
		return
	}
	s.audit(r, "alert_rule.updated", "alert_rule", id, nil)
	WriteJSON(w, http.StatusOK, rule)
}

func (s *Server) handleDeleteAlertRule(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	id := chi.URLParam(r, "id")
	rule, err := s.store.GetAlertRule(r.Context(), id)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	if rule.OwnerID != u.ID && u.Role != domain.RoleAdmin {
		WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "cannot delete another user's alert rule")
		return
	}
	if err := s.store.DeleteAlertRule(r.Context(), id); err != nil {
		WriteDomainError(w, r, err)
		return
	}
	s.audit(r, "alert_rule.deleted", "alert_rule", id, nil)
	WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
}

type previewRequest struct {
	EventType domain.AlertEventType `json:"event_type"`
	Template  domain.AlertTemplate  `json:"template"`
}

func (s *Server) handlePreviewAlertTemplate(w http.ResponseWriter, r *http.Request) {
	var req previewRequest
	if err := DecodeJSON(w, r, &req); err != nil {
		WriteProblem(w, r, http.StatusBadRequest, "invalid_json", "Bad Request", err.Error())
		return
	}
	if req.EventType == "" {
		req.EventType = domain.EventDown
	}
	days := 7
	vars := template.BuildContext(template.ContextInput{
		EventType:      req.EventType,
		Monitor:        &domain.Monitor{ID: "mon-sample", Name: "Core API", Type: domain.TypeHTTP, Status: domain.StatusDown, LastStatusCode: 503, LastLatencyMS: 245.5, LastError: "HTTP 503 Service Unavailable", TLSDaysLeft: &days},
		Node:           &domain.Node{ID: "node-sample", Name: "win-prod-01", Host: "100.64.0.10"},
		Group:          &domain.Group{ID: "grp-sample", Name: "Production"},
		Incident:       &domain.Incident{ID: "inc-sample", DurationSec: 185},
		PreviousStatus: domain.StatusUp,
		DownCount:      2,
		BaseURL:        s.cfg.PublicBaseURL,
		DeepLinkScheme: "anboalert://",
		Timestamp:      time.Now().UTC(),
	})
	base := template.DefaultTemplate(req.EventType)
	merged := template.MergeTemplate(base, req.Template)
	rendered := template.RenderTemplate(merged, vars)
	WriteJSON(w, http.StatusOK, map[string]any{"rendered": rendered, "variables": vars})
}

func (s *Server) handleListNotifications(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	q := r.URL.Query()
	limit, offset := ParsePagination(r, 50, 200)
	filter := store.NotificationLogFilter{
		ChannelID:  strings.TrimSpace(q.Get("channel_id")),
		IncidentID: strings.TrimSpace(q.Get("incident_id")),
		MonitorID:  strings.TrimSpace(q.Get("monitor_id")),
		Status:     domain.NotificationStatus(strings.TrimSpace(q.Get("status"))),
		Limit:      limit,
		Offset:     offset,
	}
	if u.Role != domain.RoleAdmin || q.Get("all") != "true" {
		filter.OwnerID = u.ID
	}
	items, err := s.store.ListNotificationLogs(r.Context(), filter)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	WriteJSON(w, http.StatusOK, PageResponse[*domain.NotificationLog]{Items: items, Total: len(items), Limit: limit, Offset: offset})
}

func (s *Server) handleRetryNotification(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	id := chi.URLParam(r, "id")
	logEntry, err := s.store.GetNotificationLog(r.Context(), id)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	if logEntry.OwnerID != u.ID && u.Role != domain.RoleAdmin {
		WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "cannot retry another user's notification")
		return
	}
	if err := s.store.ResetNotificationForRetry(r.Context(), id, time.Now().UTC()); err != nil {
		WriteDomainError(w, r, err)
		return
	}
	_ = s.disp.ProcessDue(r.Context())
	updated, _ := s.store.GetNotificationLog(r.Context(), id)
	WriteJSON(w, http.StatusOK, updated)
}

func filterNonEmpty(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		if t := strings.TrimSpace(s); t != "" {
			out = append(out, t)
		}
	}
	return out
}
