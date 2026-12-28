package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"anbo-alert/internal/clash"
	"anbo-alert/internal/domain"
	"anbo-alert/internal/store"
)

func (s *Server) handleClashProtocols(w http.ResponseWriter, _ *http.Request) {
	WriteJSON(w, http.StatusOK, map[string]any{
		"protocols":              clash.SupportedProtocols(),
		"default_test_url":       clash.DefaultTestURL,
		"default_speed_test_url": clash.DefaultSpeedTestURL,
		"default_speed_max_bytes": clash.DefaultSpeedMaxBytes,
		"default_speed_max_sec":  int(clash.DefaultSpeedMaxDuration.Seconds()),
		"default_exit_ip_url":    clash.DefaultExitIPURL,
		"default_user_agent":     clash.DefaultUserAgent,
	})
}

func (s *Server) handleListClashSubscriptions(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	owner := u.ID
	if u.Role == domain.RoleAdmin && r.URL.Query().Get("all") == "true" {
		owner = ""
	}
	items, err := s.store.ListClashSubscriptions(r.Context(), owner)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

type createClashSubRequest struct {
	Name              string            `json:"name"`
	SourceType        string            `json:"source_type"` // url | yaml | uri_list
	URL               string            `json:"url"`
	Content           string            `json:"content"` // raw YAML or Base64/URI list for yaml/uri_list
	Headers           map[string]string `json:"headers"`
	UserAgent         string            `json:"user_agent"`
	SyncIntervalMin   int               `json:"sync_interval_min"`
	Enabled           *bool             `json:"enabled"`
	TestURL           string            `json:"test_url"`
	SpeedTestURL      string            `json:"speed_test_url"`
	SpeedMaxBytes     int64             `json:"speed_max_bytes"`
	SpeedMaxDurationS int               `json:"speed_max_duration_sec"`
}

func (s *Server) handleCreateClashSubscription(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	var req createClashSubRequest
	if err := DecodeJSON(w, r, &req); err != nil {
		WriteProblem(w, r, http.StatusBadRequest, "invalid_json", "Bad Request", err.Error())
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		WriteProblem(w, r, http.StatusBadRequest, "invalid_input", "Bad Request", "name is required")
		return
	}
	sourceType := strings.ToLower(strings.TrimSpace(req.SourceType))
	if sourceType == "" {
		if strings.TrimSpace(req.URL) != "" {
			sourceType = "url"
		} else {
			sourceType = "yaml"
		}
	}
	if sourceType != "url" && sourceType != "yaml" && sourceType != "uri_list" {
		WriteProblem(w, r, http.StatusBadRequest, "invalid_input", "Bad Request", "source_type must be url, yaml, or uri_list")
		return
	}

	var (
		parsed    *clash.ParsedSubscription
		parseErr  error
	)
	if sourceType == "url" {
		if strings.TrimSpace(req.URL) == "" {
			WriteProblem(w, r, http.StatusBadRequest, "invalid_input", "Bad Request", "url is required when source_type=url")
			return
		}
		parsed, parseErr = clash.FetchSubscription(
			r.Context(),
			strings.TrimSpace(req.URL),
			req.UserAgent,
			req.Headers,
			s.cfg.AllowPrivateIPs,
			s.cfg.BlockMetadataIPs,
			20*time.Second,
		)
	} else {
		if strings.TrimSpace(req.Content) == "" {
			WriteProblem(w, r, http.StatusBadRequest, "invalid_input", "Bad Request", "content is required when source_type=yaml or uri_list")
			return
		}
		st, proxies, err := clash.ParseContent([]byte(req.Content))
		if err != nil {
			parseErr = err
		} else {
			sourceType = st
			parsed = &clash.ParsedSubscription{SourceType: st, Proxies: proxies}
		}
	}
	if parseErr != nil {
		WriteProblem(w, r, http.StatusBadRequest, "subscription_parse_failed", "Subscription Import Failed", parseErr.Error())
		return
	}

	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	syncInterval := req.SyncIntervalMin
	if syncInterval == 0 && sourceType == "url" && parsed.UpdateIntervalMin > 0 {
		syncInterval = parsed.UpdateIntervalMin
	}
	if syncInterval < 0 {
		syncInterval = 0
	}
	now := time.Now().UTC()
	sub := &domain.ClashSubscription{
		ID:                uuid.NewString(),
		OwnerID:           u.ID,
		Name:              req.Name,
		SourceType:        sourceType,
		URL:               strings.TrimSpace(req.URL),
		Headers:           req.Headers,
		UserAgent:         strings.TrimSpace(req.UserAgent),
		SyncIntervalMin:   syncInterval,
		Enabled:           enabled,
		TestURL:           strings.TrimSpace(req.TestURL),
		SpeedTestURL:      strings.TrimSpace(req.SpeedTestURL),
		SpeedMaxBytes:     req.SpeedMaxBytes,
		SpeedMaxDurationS: req.SpeedMaxDurationS,
		UploadBytes:       parsed.UploadBytes,
		DownloadBytes:     parsed.DownloadBytes,
		TotalBytes:        parsed.TotalBytes,
		ExpireAt:          parsed.ExpireAt,
		LastSyncAt:        &now,
		LastSyncStatus:    "ok",
		CreatedAt:         now,
		UpdatedAt:         now,
	}
	if err := s.store.CreateClashSubscription(r.Context(), sub); err != nil {
		WriteDomainError(w, r, err)
		return
	}
	nodes := parsedToDomainNodes(sub.ID, u.ID, parsed.Proxies)
	added, updated, removed, err := s.store.SyncClashNodes(r.Context(), sub.ID, u.ID, nodes)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	_ = s.store.UpdateClashSubscriptionSyncMeta(r.Context(), sub.ID, parsed.UploadBytes, parsed.DownloadBytes, parsed.TotalBytes, parsed.ExpireAt, "ok", "", now)
	fresh, _ := s.store.GetClashSubscription(r.Context(), sub.ID)
	if fresh != nil {
		sub = fresh
	}
	s.audit(r, "clash.subscription_created", "clash_subscription", sub.ID, map[string]any{
		"name": sub.Name, "source_type": sub.SourceType, "added": added,
	})
	s.hub.Publish(domain.SSEEvent{
		Type:    "clash.subscription_synced",
		OwnerID: sub.OwnerID,
		Payload: map[string]any{"subscription_id": sub.ID, "added": added, "updated": updated, "removed": removed},
	})
	WriteJSON(w, http.StatusCreated, map[string]any{
		"subscription": sub,
		"added":        added,
		"updated":      updated,
		"removed":      removed,
	})
}

func (s *Server) handleGetClashSubscription(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	sub, err := s.store.GetClashSubscription(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	if sub.OwnerID != u.ID && u.Role != domain.RoleAdmin {
		WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "cannot access another user's subscription")
		return
	}
	WriteJSON(w, http.StatusOK, sub)
}

type updateClashSubRequest struct {
	Name              *string           `json:"name"`
	URL               *string           `json:"url"`
	Headers           map[string]string `json:"headers"`
	UserAgent         *string           `json:"user_agent"`
	SyncIntervalMin   *int              `json:"sync_interval_min"`
	Enabled           *bool             `json:"enabled"`
	TestURL           *string           `json:"test_url"`
	SpeedTestURL      *string           `json:"speed_test_url"`
	SpeedMaxBytes     *int64            `json:"speed_max_bytes"`
	SpeedMaxDurationS *int              `json:"speed_max_duration_sec"`
}

func (s *Server) handleUpdateClashSubscription(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	id := chi.URLParam(r, "id")
	sub, err := s.store.GetClashSubscription(r.Context(), id)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	if sub.OwnerID != u.ID && u.Role != domain.RoleAdmin {
		WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "cannot edit another user's subscription")
		return
	}
	var req updateClashSubRequest
	if err := DecodeJSON(w, r, &req); err != nil {
		WriteProblem(w, r, http.StatusBadRequest, "invalid_json", "Bad Request", err.Error())
		return
	}
	if req.Name != nil && strings.TrimSpace(*req.Name) != "" {
		sub.Name = strings.TrimSpace(*req.Name)
	}
	if req.URL != nil && strings.TrimSpace(*req.URL) != "" && !strings.Contains(*req.URL, "****") {
		sub.URL = strings.TrimSpace(*req.URL)
		sub.SourceType = "url"
	}
	if req.Headers != nil {
		sub.Headers = req.Headers
	}
	if req.UserAgent != nil {
		sub.UserAgent = strings.TrimSpace(*req.UserAgent)
	}
	if req.SyncIntervalMin != nil && *req.SyncIntervalMin >= 0 {
		sub.SyncIntervalMin = *req.SyncIntervalMin
	}
	if req.Enabled != nil {
		sub.Enabled = *req.Enabled
	}
	if req.TestURL != nil {
		sub.TestURL = strings.TrimSpace(*req.TestURL)
	}
	if req.SpeedTestURL != nil {
		sub.SpeedTestURL = strings.TrimSpace(*req.SpeedTestURL)
	}
	if req.SpeedMaxBytes != nil && *req.SpeedMaxBytes > 0 {
		sub.SpeedMaxBytes = *req.SpeedMaxBytes
	}
	if req.SpeedMaxDurationS != nil && *req.SpeedMaxDurationS > 0 {
		sub.SpeedMaxDurationS = *req.SpeedMaxDurationS
	}
	sub.UpdatedAt = time.Now().UTC()
	if err := s.store.UpdateClashSubscription(r.Context(), sub); err != nil {
		WriteDomainError(w, r, err)
		return
	}
	s.audit(r, "clash.subscription_updated", "clash_subscription", id, nil)
	WriteJSON(w, http.StatusOK, sub)
}

func (s *Server) handleDeleteClashSubscription(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	id := chi.URLParam(r, "id")
	sub, err := s.store.GetClashSubscription(r.Context(), id)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	if sub.OwnerID != u.ID && u.Role != domain.RoleAdmin {
		WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "cannot delete another user's subscription")
		return
	}
	if err := s.store.DeleteClashSubscription(r.Context(), id); err != nil {
		WriteDomainError(w, r, err)
		return
	}
	s.audit(r, "clash.subscription_deleted", "clash_subscription", id, nil)
	WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
}

type syncClashSubRequest struct {
	Content string `json:"content"` // optional replacement YAML/URI content for pasted subscriptions
}

func (s *Server) handleSyncClashSubscription(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	id := chi.URLParam(r, "id")
	sub, err := s.store.GetClashSubscription(r.Context(), id)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	if sub.OwnerID != u.ID && u.Role != domain.RoleAdmin {
		WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "cannot sync another user's subscription")
		return
	}
	var req syncClashSubRequest
	_ = DecodeJSON(w, r, &req)

	now := time.Now().UTC()
	var parsed *clash.ParsedSubscription
	if strings.TrimSpace(req.Content) != "" {
		st, proxies, err := clash.ParseContent([]byte(req.Content))
		if err != nil {
			_ = s.store.UpdateClashSubscriptionSyncMeta(r.Context(), sub.ID, sub.UploadBytes, sub.DownloadBytes, sub.TotalBytes, sub.ExpireAt, "failed", err.Error(), now)
			WriteProblem(w, r, http.StatusBadRequest, "subscription_parse_failed", "Sync Failed", err.Error())
			return
		}
		parsed = &clash.ParsedSubscription{SourceType: st, Proxies: proxies}
	} else if sub.SourceType == "url" && sub.URL != "" {
		parsed, err = clash.FetchSubscription(
			r.Context(), sub.URL, sub.UserAgent, sub.Headers,
			s.cfg.AllowPrivateIPs, s.cfg.BlockMetadataIPs, 20*time.Second,
		)
		if err != nil {
			_ = s.store.UpdateClashSubscriptionSyncMeta(r.Context(), sub.ID, sub.UploadBytes, sub.DownloadBytes, sub.TotalBytes, sub.ExpireAt, "failed", err.Error(), now)
			WriteProblem(w, r, http.StatusBadGateway, "subscription_fetch_failed", "Sync Failed", err.Error())
			return
		}
	} else {
		WriteProblem(w, r, http.StatusBadRequest, "invalid_input", "Bad Request", "pasted subscriptions require content to re-sync")
		return
	}

	nodes := parsedToDomainNodes(sub.ID, sub.OwnerID, parsed.Proxies)
	added, updated, removed, err := s.store.SyncClashNodes(r.Context(), sub.ID, sub.OwnerID, nodes)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	_ = s.store.UpdateClashSubscriptionSyncMeta(r.Context(), sub.ID, parsed.UploadBytes, parsed.DownloadBytes, parsed.TotalBytes, parsed.ExpireAt, "ok", "", now)
	fresh, _ := s.store.GetClashSubscription(r.Context(), sub.ID)
	s.hub.Publish(domain.SSEEvent{
		Type:    "clash.subscription_synced",
		OwnerID: sub.OwnerID,
		Payload: map[string]any{"subscription_id": sub.ID, "added": added, "updated": updated, "removed": removed},
	})
	WriteJSON(w, http.StatusOK, map[string]any{
		"subscription": fresh,
		"added":        added,
		"updated":      updated,
		"removed":      removed,
	})
}

type clashTestRequest struct {
	NodeIDs           []string `json:"node_ids"`
	TestURL           string   `json:"test_url"`
	ExpectedStatus    string   `json:"expected_status"`
	TimeoutMS         int      `json:"timeout_ms"`
	CheckSpeed        bool     `json:"check_speed"`
	SpeedTestURL      string   `json:"speed_test_url"`
	SpeedMaxBytes     int64    `json:"speed_max_bytes"`
	SpeedMaxDurationS int      `json:"speed_max_duration_sec"`
	CheckExitIP       bool     `json:"check_exit_ip"`
	ExitIPURL         string   `json:"exit_ip_url"`
	Concurrency       int      `json:"concurrency"`
}

func (s *Server) handleTestClashSubscription(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	id := chi.URLParam(r, "id")
	sub, err := s.store.GetClashSubscription(r.Context(), id)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	if sub.OwnerID != u.ID && u.Role != domain.RoleAdmin {
		WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "cannot test another user's subscription")
		return
	}
	var req clashTestRequest
	_ = DecodeJSON(w, r, &req)

	allNodes, err := s.store.ListClashNodes(r.Context(), store.ClashNodeFilter{SubscriptionID: id})
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	filterSet := make(map[string]bool, len(req.NodeIDs))
	for _, nid := range req.NodeIDs {
		filterSet[nid] = true
	}
	targets := make([]domain.ClashNode, 0, len(allNodes))
	for _, n := range allNodes {
		if len(filterSet) > 0 && !filterSet[n.ID] {
			continue
		}
		targets = append(targets, *n)
	}
	opts := s.buildClashTestOptions(sub, req)
	results := clash.BatchTest(r.Context(), targets, opts, req.Concurrency, func(res domain.ClashNodeTestResult) {
		if res.NodeID != "" {
			_ = s.store.UpdateClashNodeTestResult(context.Background(), res.NodeID, res)
		}
		s.hub.Publish(domain.SSEEvent{
			Type:    "clash.node_tested",
			OwnerID: sub.OwnerID,
			Payload: map[string]any{
				"subscription_id": sub.ID,
				"result":          res,
			},
		})
	})

	availCount := 0
	for _, res := range results {
		if res.Available {
			availCount++
		}
	}
	WriteJSON(w, http.StatusOK, map[string]any{
		"total":     len(results),
		"available": availCount,
		"items":     results,
	})
}

func (s *Server) handleListClashNodes(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	q := r.URL.Query()
	f := store.ClashNodeFilter{
		SubscriptionID: strings.TrimSpace(q.Get("subscription_id")),
		Protocol:       strings.TrimSpace(q.Get("protocol")),
		Query:          strings.TrimSpace(q.Get("q")),
		IncludeRemoved: q.Get("include_removed") == "true",
	}
	if u.Role != domain.RoleAdmin || q.Get("all") != "true" {
		f.OwnerID = u.ID
	}
	if av := strings.TrimSpace(q.Get("available")); av != "" {
		b := av == "true" || av == "1"
		f.Available = &b
	}
	items, err := s.store.ListClashNodes(r.Context(), f)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	for _, n := range items {
		n.Config = clash.RedactProxyJSON(n.Config)
	}
	WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleGetClashNode(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	n, err := s.store.GetClashNode(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	if n.OwnerID != u.ID && u.Role != domain.RoleAdmin {
		WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "cannot access another user's proxy node")
		return
	}
	n.Config = clash.RedactProxyJSON(n.Config)
	WriteJSON(w, http.StatusOK, n)
}

func (s *Server) handleDeleteClashNode(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	id := chi.URLParam(r, "id")
	n, err := s.store.GetClashNode(r.Context(), id)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	if n.OwnerID != u.ID && u.Role != domain.RoleAdmin {
		WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "cannot delete another user's proxy node")
		return
	}
	if err := s.store.DeleteClashNode(r.Context(), id); err != nil {
		WriteDomainError(w, r, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleTestClashNode(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	id := chi.URLParam(r, "id")
	n, err := s.store.GetClashNode(r.Context(), id)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	if n.OwnerID != u.ID && u.Role != domain.RoleAdmin {
		WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "cannot test another user's proxy node")
		return
	}
	var req clashTestRequest
	_ = DecodeJSON(w, r, &req)
	sub, _ := s.store.GetClashSubscription(r.Context(), n.SubscriptionID)
	var mapping map[string]any
	if err := json.Unmarshal(n.Config, &mapping); err != nil {
		WriteProblem(w, r, http.StatusInternalServerError, "invalid_node_config", "Internal Server Error", err.Error())
		return
	}
	res := clash.TestProxy(r.Context(), mapping, s.buildClashTestOptions(sub, req))
	res.NodeID = n.ID
	_ = s.store.UpdateClashNodeTestResult(r.Context(), n.ID, res)
	s.hub.Publish(domain.SSEEvent{
		Type:    "clash.node_tested",
		OwnerID: n.OwnerID,
		Payload: map[string]any{"subscription_id": n.SubscriptionID, "result": res},
	})
	WriteJSON(w, http.StatusOK, res)
}

type adHocClashTestRequest struct {
	Proxy             map[string]any `json:"proxy"`
	ProxyURI          string         `json:"proxy_uri"`
	clashTestRequest
}

func (s *Server) handleTestClashAdHoc(w http.ResponseWriter, r *http.Request) {
	var req adHocClashTestRequest
	if err := DecodeJSON(w, r, &req); err != nil {
		WriteProblem(w, r, http.StatusBadRequest, "invalid_json", "Bad Request", err.Error())
		return
	}
	parsed, err := clash.ParseSingleProxy(req.Proxy, req.ProxyURI)
	if err != nil {
		WriteProblem(w, r, http.StatusBadRequest, "invalid_proxy", "Bad Request", err.Error())
		return
	}
	res := clash.TestProxy(r.Context(), parsed.Mapping, s.buildClashTestOptions(nil, req.clashTestRequest))
	WriteJSON(w, http.StatusOK, res)
}

type promoteClashNodeRequest struct {
	GroupID           string  `json:"group_id"`
	NodeID            string  `json:"node_id"`
	Name              string  `json:"name"`
	IntervalSec       int     `json:"interval_sec"`
	MaxLatencyMS      float64 `json:"max_latency_ms"`
	CheckSpeed        bool    `json:"check_speed"`
	SpeedTestURL      string  `json:"speed_test_url"`
	SpeedMaxBytes     int64   `json:"speed_max_bytes"`
	SpeedMaxDurationS int     `json:"speed_max_duration_sec"`
	MinSpeedMbps      float64 `json:"min_speed_mbps"`
	FailOnSlow        bool    `json:"fail_on_slow"`
	CheckExitIP       bool    `json:"check_exit_ip"`
}

func (s *Server) handlePromoteClashNode(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	if !domain.HasPermission(u.Role, u.Permissions, domain.PermMonitorsCreate) {
		WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "missing permission: monitors.create")
		return
	}
	id := chi.URLParam(r, "id")
	cn, err := s.store.GetClashNode(r.Context(), id)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	if cn.OwnerID != u.ID && u.Role != domain.RoleAdmin {
		WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "cannot promote another user's proxy node")
		return
	}
	var req promoteClashNodeRequest
	_ = DecodeJSON(w, r, &req)
	sub, _ := s.store.GetClashSubscription(r.Context(), cn.SubscriptionID)

	var proxyMap map[string]any
	if err := json.Unmarshal(cn.Config, &proxyMap); err != nil {
		WriteDomainError(w, r, err)
		return
	}
	cfgMap := map[string]any{
		"proxy":         proxyMap,
		"check_speed":   req.CheckSpeed,
		"min_speed_mbps": req.MinSpeedMbps,
		"max_latency_ms": req.MaxLatencyMS,
		"fail_on_slow":  req.FailOnSlow,
		"check_exit_ip": req.CheckExitIP,
	}
	if sub != nil {
		if sub.TestURL != "" {
			cfgMap["test_url"] = sub.TestURL
		}
		if sub.SpeedTestURL != "" {
			cfgMap["speed_test_url"] = sub.SpeedTestURL
		}
		if sub.SpeedMaxBytes > 0 {
			cfgMap["speed_max_bytes"] = sub.SpeedMaxBytes
		}
		if sub.SpeedMaxDurationS > 0 {
			cfgMap["speed_max_duration_sec"] = sub.SpeedMaxDurationS
		}
	}
	if req.SpeedTestURL != "" {
		cfgMap["speed_test_url"] = req.SpeedTestURL
	}
	if req.SpeedMaxBytes > 0 {
		cfgMap["speed_max_bytes"] = req.SpeedMaxBytes
	}
	if req.SpeedMaxDurationS > 0 {
		cfgMap["speed_max_duration_sec"] = req.SpeedMaxDurationS
	}
	rawCfg, err := json.Marshal(cfgMap)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	if err := s.registry.Validate(domain.TypeClashProxy, rawCfg); err != nil {
		WriteDomainError(w, r, err)
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = cn.Name
	}
	interval := req.IntervalSec
	if interval <= 0 {
		interval = 120
	}
	if interval < s.cfg.MinIntervalSec {
		interval = s.cfg.MinIntervalSec
	}
	now := time.Now().UTC()
	m := &domain.Monitor{
		ID:                uuid.NewString(),
		OwnerID:           u.ID,
		GroupID:           strings.TrimSpace(req.GroupID),
		NodeID:            strings.TrimSpace(req.NodeID),
		Name:              name,
		Type:              domain.TypeClashProxy,
		Config:            rawCfg,
		IntervalSec:       interval,
		RetryIntervalSec:  30,
		MaxRetries:        3,
		RecoveryThreshold: 2,
		TimeoutMS:         20000,
		Enabled:           true,
		Tags:              []string{"clash", cn.Protocol},
		Status:            domain.StatusPending,
		MyAccess:          domain.AccessManage,
		CreatedAt:         now,
		UpdatedAt:         now,
	}
	if err := s.store.CreateMonitor(r.Context(), m); err != nil {
		WriteDomainError(w, r, err)
		return
	}
	_ = s.store.LinkClashNodeMonitor(r.Context(), cn.ID, m.ID)
	if m.NodeID != "" {
		_, _ = s.store.RecalculateNodeStatus(r.Context(), m.NodeID)
	}
	s.sched.NotifyReload()
	s.audit(r, "clash.node_promoted", "monitor", m.ID, map[string]any{"clash_node_id": cn.ID, "protocol": cn.Protocol})
	m.Config = RedactMonitorConfig(m.Config)
	WriteJSON(w, http.StatusCreated, m)
}

func (s *Server) buildClashTestOptions(sub *domain.ClashSubscription, req clashTestRequest) clash.TestOptions {
	opts := clash.TestOptions{
		TestURL:          clash.DefaultTestURL,
		ExpectedStatus:   req.ExpectedStatus,
		Timeout:          clash.DefaultTestTimeout,
		CheckSpeed:       req.CheckSpeed,
		SpeedTestURL:     clash.DefaultSpeedTestURL,
		SpeedMaxBytes:    clash.DefaultSpeedMaxBytes,
		SpeedMaxDuration: clash.DefaultSpeedMaxDuration,
		CheckExitIP:      req.CheckExitIP,
		ExitIPURL:        req.ExitIPURL,
		AllowPrivateIPs:  s.cfg.AllowPrivateIPs,
		BlockMetadataIPs: s.cfg.BlockMetadataIPs,
	}
	if sub != nil {
		if sub.TestURL != "" {
			opts.TestURL = sub.TestURL
		}
		if sub.SpeedTestURL != "" {
			opts.SpeedTestURL = sub.SpeedTestURL
		}
		if sub.SpeedMaxBytes > 0 {
			opts.SpeedMaxBytes = sub.SpeedMaxBytes
		}
		if sub.SpeedMaxDurationS > 0 {
			opts.SpeedMaxDuration = time.Duration(sub.SpeedMaxDurationS) * time.Second
		}
	}
	if req.TestURL != "" {
		opts.TestURL = req.TestURL
	}
	if req.TimeoutMS > 0 {
		opts.Timeout = time.Duration(req.TimeoutMS) * time.Millisecond
	}
	if req.SpeedTestURL != "" {
		opts.SpeedTestURL = req.SpeedTestURL
	}
	if req.SpeedMaxBytes > 0 {
		opts.SpeedMaxBytes = req.SpeedMaxBytes
	}
	if req.SpeedMaxDurationS > 0 {
		opts.SpeedMaxDuration = time.Duration(req.SpeedMaxDurationS) * time.Second
	}
	return opts
}

func parsedToDomainNodes(subID, ownerID string, proxies []clash.ParsedProxy) []*domain.ClashNode {
	out := make([]*domain.ClashNode, 0, len(proxies))
	for _, p := range proxies {
		out = append(out, &domain.ClashNode{
			OwnerID:        ownerID,
			SubscriptionID: subID,
			StableKey:      p.StableKey,
			Name:           p.Name,
			Protocol:       p.Protocol,
			Server:         p.Server,
			Port:           p.Port,
			UDP:            p.UDP,
			Config:         p.RawJSON,
		})
	}
	return out
}
