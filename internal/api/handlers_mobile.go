package api

import (
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"anbo-alert/internal/crypto"
	"anbo-alert/internal/domain"
	"anbo-alert/internal/notify/bark"
	"anbo-alert/internal/store"
)

// handleMobileBootstrap returns a single-roundtrip startup payload tailored for the future iPhone SwiftUI client.
func (s *Server) handleMobileBootstrap(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	sum, err := s.store.GetDashboardSummaryForUser(r.Context(), u)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	openIncidents, _ := s.store.ListIncidentsForUser(r.Context(), u, store.IncidentFilter{
		State: domain.IncidentOpen,
		Limit: 20,
	})
	icmpAvail, icmpReason := s.registry.ICMPCapability()
	WriteJSON(w, http.StatusOK, map[string]any{
		"user":               u,
		"summary":            sum,
		"open_incidents":     openIncidents,
		"sse_last_event_id":  s.hub.LastID(),
		"deep_link_scheme":   "anboalert://",
		"public_base_url":    s.cfg.PublicBaseURL,
		"server_version":     s.cfg.AppVersion,
		"icmp_available":     icmpAvail,
		"icmp_reason":        icmpReason,
		"bark_catalog_ver":   "v1",
		"probes_catalog_ver": "v1",
		"permissions_list":   domain.AllPermissions,
		"bark_sounds_count":  len(bark.Catalog().Sounds),
	})
}

type registerDeviceRequest struct {
	Platform    string `json:"platform"`
	DeviceToken string `json:"device_token"`
	DeviceName  string `json:"device_name"`
	AppVersion  string `json:"app_version"`
}

func (s *Server) handleRegisterDevice(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	var req registerDeviceRequest
	if err := DecodeJSON(w, r, &req); err != nil {
		WriteProblem(w, r, http.StatusBadRequest, "invalid_json", "Bad Request", err.Error())
		return
	}
	if strings.TrimSpace(req.DeviceToken) == "" {
		WriteProblem(w, r, http.StatusBadRequest, "invalid_input", "Bad Request", "device_token is required")
		return
	}
	platform := strings.ToLower(strings.TrimSpace(req.Platform))
	if platform == "" {
		platform = "ios"
	}
	now := time.Now().UTC()
	dev := &domain.DeviceRegistration{
		ID:          uuid.NewString(),
		UserID:      u.ID,
		Platform:    platform,
		DeviceToken: strings.TrimSpace(req.DeviceToken),
		MaskedToken: crypto.MaskSecret(req.DeviceToken),
		DeviceName:  strings.TrimSpace(req.DeviceName),
		AppVersion:  strings.TrimSpace(req.AppVersion),
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	if err := s.store.UpsertDeviceRegistration(r.Context(), dev); err != nil {
		WriteDomainError(w, r, err)
		return
	}
	s.audit(r, "device.registered", "device", dev.ID, map[string]any{"platform": dev.Platform, "device_name": dev.DeviceName})
	WriteJSON(w, http.StatusCreated, dev)
}

func (s *Server) handleListDevices(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	items, err := s.store.ListUserDevices(r.Context(), u.ID)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleDeleteDevice(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	id := chi.URLParam(r, "id")
	if err := s.store.DeleteDeviceRegistration(r.Context(), id, u.ID); err != nil {
		WriteDomainError(w, r, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
}
