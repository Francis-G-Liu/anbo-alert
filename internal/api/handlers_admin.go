package api

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"anbo-alert/internal/auth"
	"anbo-alert/internal/domain"
	"anbo-alert/internal/store"
)

// --- Admin Users ---

func (s *Server) handleAdminListUsers(w http.ResponseWriter, r *http.Request) {
	items, err := s.store.ListUsers(r.Context())
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

type adminCreateUserRequest struct {
	Username           string            `json:"username"`
	DisplayName        string            `json:"display_name"`
	Email              string            `json:"email"`
	Password           string            `json:"password"`
	Role               domain.Role       `json:"role"`
	Permissions        []string          `json:"permissions"`
	Active             *bool             `json:"active"`
	MustChangePassword *bool             `json:"must_change_password"`
	Timezone           string            `json:"timezone"`
	Quota              *domain.UserQuota `json:"quota"`
}

func (s *Server) handleAdminCreateUser(w http.ResponseWriter, r *http.Request) {
	admin := CurrentUser(r)
	var req adminCreateUserRequest
	if err := DecodeJSON(w, r, &req); err != nil {
		WriteProblem(w, r, http.StatusBadRequest, "invalid_json", "Bad Request", err.Error())
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if req.Username == "" {
		WriteProblem(w, r, http.StatusBadRequest, "invalid_input", "Bad Request", "username is required")
		return
	}
	if req.Role == "" {
		req.Role = domain.RoleMember
	}
	if err := auth.ValidateRole(req.Role); err != nil {
		WriteDomainError(w, r, err)
		return
	}
	perms, err := auth.SanitizePermissions(req.Role, req.Permissions)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	tempPass := ""
	pass := req.Password
	mustChange := true
	if strings.TrimSpace(pass) == "" {
		tempPass, err = auth.GenerateRandomPassword(20)
		if err != nil {
			WriteDomainError(w, r, err)
			return
		}
		pass = tempPass
	} else if len(pass) < 8 {
		WriteProblem(w, r, http.StatusBadRequest, "weak_password", "Bad Request", "password must be at least 8 characters")
		return
	} else if req.MustChangePassword != nil {
		mustChange = *req.MustChangePassword
	}
	hash, err := auth.HashPassword(pass)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	active := true
	if req.Active != nil {
		active = *req.Active
	}
	tz := strings.TrimSpace(req.Timezone)
	if tz == "" {
		tz = s.cfg.DefaultTimezone
	}
	now := time.Now().UTC()
	u := &domain.User{
		ID:                 uuid.NewString(),
		Username:           req.Username,
		DisplayName:        strings.TrimSpace(req.DisplayName),
		Email:              strings.TrimSpace(req.Email),
		PasswordHash:       hash,
		Role:               req.Role,
		Permissions:        perms,
		Active:             active,
		MustChangePassword: mustChange,
		Timezone:           tz,
		CreatedBy:          admin.ID,
		CreatedAt:          now,
		UpdatedAt:          now,
	}
	if req.Quota != nil {
		u.Quota = *req.Quota
	}
	if err := s.store.CreateUser(r.Context(), u); err != nil {
		WriteDomainError(w, r, err)
		return
	}
	s.audit(r, "admin.user_created", "user", u.ID, map[string]any{"username": u.Username, "role": u.Role, "permissions": u.Permissions})
	resp := map[string]any{"user": u}
	if tempPass != "" {
		resp["temporary_password"] = tempPass
	}
	WriteJSON(w, http.StatusCreated, resp)
}

func (s *Server) handleAdminGetUser(w http.ResponseWriter, r *http.Request) {
	u, err := s.store.GetUserByID(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	cnt, _ := s.store.CountUserResources(r.Context(), u.ID)
	WriteJSON(w, http.StatusOK, map[string]any{"user": u, "resources": cnt})
}

type adminUpdateUserRequest struct {
	DisplayName *string           `json:"display_name"`
	Email       *string           `json:"email"`
	Active      *bool             `json:"active"`
	Timezone    *string           `json:"timezone"`
	Quota       *domain.UserQuota `json:"quota"`
}

func (s *Server) handleAdminUpdateUser(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	u, err := s.store.GetUserByID(r.Context(), id)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	var req adminUpdateUserRequest
	if err := DecodeJSON(w, r, &req); err != nil {
		WriteProblem(w, r, http.StatusBadRequest, "invalid_json", "Bad Request", err.Error())
		return
	}
	if req.DisplayName != nil {
		u.DisplayName = strings.TrimSpace(*req.DisplayName)
	}
	if req.Email != nil {
		u.Email = strings.TrimSpace(*req.Email)
	}
	if req.Active != nil {
		if id == CurrentUser(r).ID && !*req.Active {
			WriteProblem(w, r, http.StatusBadRequest, "invalid_input", "Bad Request", "cannot disable your own admin account")
			return
		}
		u.Active = *req.Active
		if !u.Active {
			_, _ = s.store.RevokeAllUserSessions(r.Context(), u.ID)
		}
	}
	if req.Timezone != nil && strings.TrimSpace(*req.Timezone) != "" {
		u.Timezone = strings.TrimSpace(*req.Timezone)
	}
	if req.Quota != nil {
		u.Quota = *req.Quota
	}
	u.UpdatedAt = time.Now().UTC()
	if err := s.store.UpdateUser(r.Context(), u); err != nil {
		WriteDomainError(w, r, err)
		return
	}
	s.audit(r, "admin.user_updated", "user", u.ID, map[string]any{"active": u.Active})
	WriteJSON(w, http.StatusOK, u)
}

func (s *Server) handleAdminDeleteUser(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if id == CurrentUser(r).ID {
		WriteProblem(w, r, http.StatusBadRequest, "invalid_input", "Bad Request", "cannot delete your own account")
		return
	}
	if err := s.store.DeleteUser(r.Context(), id); err != nil {
		WriteDomainError(w, r, err)
		return
	}
	s.audit(r, "admin.user_deleted", "user", id, nil)
	WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
}

type updatePermissionsRequest struct {
	Role        domain.Role `json:"role"`
	Permissions []string    `json:"permissions"`
}

func (s *Server) handleAdminUpdatePermissions(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	u, err := s.store.GetUserByID(r.Context(), id)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	var req updatePermissionsRequest
	if err := DecodeJSON(w, r, &req); err != nil {
		WriteProblem(w, r, http.StatusBadRequest, "invalid_json", "Bad Request", err.Error())
		return
	}
	if req.Role == "" {
		req.Role = u.Role
	}
	if err := auth.ValidateRole(req.Role); err != nil {
		WriteDomainError(w, r, err)
		return
	}
	perms, err := auth.SanitizePermissions(req.Role, req.Permissions)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	u.Role = req.Role
	u.Permissions = perms
	u.UpdatedAt = time.Now().UTC()
	if err := s.store.UpdateUser(r.Context(), u); err != nil {
		WriteDomainError(w, r, err)
		return
	}
	s.audit(r, "admin.permissions_updated", "user", u.ID, map[string]any{"role": u.Role, "permissions": u.Permissions})
	WriteJSON(w, http.StatusOK, u)
}

func (s *Server) handleAdminEffectiveAccess(w http.ResponseWriter, r *http.Request) {
	u, err := s.store.GetUserByID(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	summary, err := s.store.GetUserEffectiveAccessSummary(r.Context(), u)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{
		"user":             u,
		"effective_access": summary,
	})
}

type resetPasswordRequest struct {
	NewPassword    string `json:"new_password"`
	RevokeSessions *bool  `json:"revoke_sessions"`
}

func (s *Server) handleAdminResetPassword(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var req resetPasswordRequest
	_ = DecodeJSON(w, r, &req)
	pass := req.NewPassword
	tempPass := ""
	var err error
	if strings.TrimSpace(pass) == "" {
		tempPass, err = auth.GenerateRandomPassword(20)
		if err != nil {
			WriteDomainError(w, r, err)
			return
		}
		pass = tempPass
	} else if len(pass) < 8 {
		WriteProblem(w, r, http.StatusBadRequest, "weak_password", "Bad Request", "password must be at least 8 characters")
		return
	}
	hash, err := auth.HashPassword(pass)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	if err := s.store.UpdateUserPassword(r.Context(), id, hash, true); err != nil {
		WriteDomainError(w, r, err)
		return
	}
	revoked := int64(0)
	if req.RevokeSessions == nil || *req.RevokeSessions {
		revoked, _ = s.store.RevokeAllUserSessions(r.Context(), id)
	}
	s.audit(r, "admin.password_reset", "user", id, map[string]any{"sessions_revoked": revoked})
	resp := map[string]any{"ok": true, "sessions_revoked": revoked}
	if tempPass != "" {
		resp["temporary_password"] = tempPass
	}
	WriteJSON(w, http.StatusOK, resp)
}

func (s *Server) handleAdminRevokeSessions(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	n, err := s.store.RevokeAllUserSessions(r.Context(), id)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	s.audit(r, "admin.sessions_revoked", "user", id, map[string]any{"count": n})
	WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "revoked": n})
}

// --- Service-Level Authorization Grants ---

func (s *Server) handleListGrants(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	if !domain.HasPermission(u.Role, u.Permissions, domain.PermGrantsManage) && u.Role != domain.RoleAdmin {
		WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "missing permission: grants.manage")
		return
	}
	q := r.URL.Query()
	items, err := s.store.ListGrants(r.Context(), store.GrantFilter{
		SubjectID:      strings.TrimSpace(q.Get("user_id")),
		ResourceType:   domain.ResourceType(strings.TrimSpace(q.Get("resource_type"))),
		ResourceID:     strings.TrimSpace(q.Get("resource_id")),
		IncludeExpired: q.Get("include_expired") == "true",
	})
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

type createGrantRequest struct {
	UserID       string              `json:"user_id"`
	ResourceType domain.ResourceType `json:"resource_type"`
	ResourceID   string              `json:"resource_id"`
	AccessLevel  domain.AccessLevel  `json:"access_level"`
	ExpiresAt    *time.Time          `json:"expires_at"`
	Note         string              `json:"note"`
}

func (s *Server) handleCreateGrant(w http.ResponseWriter, r *http.Request) {
	actor := CurrentUser(r)
	if !domain.HasPermission(actor.Role, actor.Permissions, domain.PermGrantsManage) && actor.Role != domain.RoleAdmin {
		WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "missing permission: grants.manage")
		return
	}
	var req createGrantRequest
	if err := DecodeJSON(w, r, &req); err != nil {
		WriteProblem(w, r, http.StatusBadRequest, "invalid_json", "Bad Request", err.Error())
		return
	}
	if err := auth.ValidateResourceType(req.ResourceType, false); err != nil {
		WriteDomainError(w, r, err)
		return
	}
	if err := auth.ValidateAccessLevel(req.AccessLevel); err != nil {
		WriteDomainError(w, r, err)
		return
	}
	// Non-admins can only delegate access on resources they hold Manage access to.
	if actor.Role != domain.RoleAdmin {
		lvl, err := s.store.EffectiveAccess(r.Context(), actor, req.ResourceType, req.ResourceID)
		if err != nil || !lvl.Satisfies(domain.AccessManage) {
			WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "manage access required to grant on this resource")
			return
		}
	}
	if _, err := s.store.GetUserByID(r.Context(), req.UserID); err != nil {
		WriteDomainError(w, r, err)
		return
	}
	g := &domain.ResourceGrant{
		ID:           uuid.NewString(),
		SubjectType:  "user",
		SubjectID:    req.UserID,
		ResourceType: req.ResourceType,
		ResourceID:   req.ResourceID,
		AccessLevel:  req.AccessLevel,
		GrantedBy:    actor.ID,
		ExpiresAt:    req.ExpiresAt,
		Note:         strings.TrimSpace(req.Note),
		CreatedAt:    time.Now().UTC(),
	}
	if err := s.store.CreateGrant(r.Context(), g); err != nil {
		WriteDomainError(w, r, err)
		return
	}
	s.audit(r, "grant.created", string(g.ResourceType), g.ResourceID, map[string]any{
		"user_id": g.SubjectID, "access_level": g.AccessLevel, "expires_at": g.ExpiresAt,
	})
	WriteJSON(w, http.StatusCreated, g)
}

func (s *Server) handleDeleteGrant(w http.ResponseWriter, r *http.Request) {
	actor := CurrentUser(r)
	if !domain.HasPermission(actor.Role, actor.Permissions, domain.PermGrantsManage) && actor.Role != domain.RoleAdmin {
		WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "missing permission: grants.manage")
		return
	}
	id := chi.URLParam(r, "id")
	g, err := s.store.GetGrant(r.Context(), id)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	if actor.Role != domain.RoleAdmin {
		lvl, err := s.store.EffectiveAccess(r.Context(), actor, g.ResourceType, g.ResourceID)
		if err != nil || !lvl.Satisfies(domain.AccessManage) {
			WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "manage access required to revoke grant")
			return
		}
	}
	if err := s.store.DeleteGrant(r.Context(), id); err != nil {
		WriteDomainError(w, r, err)
		return
	}
	s.audit(r, "grant.deleted", string(g.ResourceType), g.ResourceID, map[string]any{"grant_id": id, "user_id": g.SubjectID})
	WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
}

type transferOwnershipRequest struct {
	FromUserID   string              `json:"from_user_id"`
	ToUserID     string              `json:"to_user_id"`
	ResourceType domain.ResourceType `json:"resource_type"`
	ResourceID   string              `json:"resource_id"`
}

func (s *Server) handleAdminTransferOwnership(w http.ResponseWriter, r *http.Request) {
	var req transferOwnershipRequest
	if err := DecodeJSON(w, r, &req); err != nil {
		WriteProblem(w, r, http.StatusBadRequest, "invalid_json", "Bad Request", err.Error())
		return
	}
	if req.FromUserID == "" || req.ToUserID == "" {
		WriteProblem(w, r, http.StatusBadRequest, "invalid_input", "Bad Request", "from_user_id and to_user_id are required")
		return
	}
	if err := s.store.TransferOwnership(r.Context(), req.FromUserID, req.ToUserID, req.ResourceType, req.ResourceID); err != nil {
		WriteDomainError(w, r, err)
		return
	}
	s.audit(r, "admin.ownership_transferred", string(req.ResourceType), req.ResourceID, map[string]any{
		"from_user_id": req.FromUserID, "to_user_id": req.ToUserID,
	})
	WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// --- Settings, Audit, System Status & Hot Backup ---

func (s *Server) handleAdminGetSettings(w http.ResponseWriter, r *http.Request) {
	m, err := s.store.ListSettings(r.Context())
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"settings": m})
}

func (s *Server) handleAdminPutSettings(w http.ResponseWriter, r *http.Request) {
	var payload map[string]json.RawMessage
	if err := DecodeJSON(w, r, &payload); err != nil {
		WriteProblem(w, r, http.StatusBadRequest, "invalid_json", "Bad Request", err.Error())
		return
	}
	keys := make([]string, 0, len(payload))
	for k, v := range payload {
		if err := s.store.SetSetting(r.Context(), k, string(v)); err != nil {
			WriteDomainError(w, r, err)
			return
		}
		keys = append(keys, k)
	}
	s.audit(r, "admin.settings_updated", "settings", "", map[string]any{"keys": keys})
	WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "updated_keys": keys})
}

func (s *Server) handleAdminAuditLogs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, offset := ParsePagination(r, 100, 500)
	items, err := s.store.ListAuditLogs(r.Context(), store.AuditLogFilter{
		UserID:       strings.TrimSpace(q.Get("user_id")),
		Action:       strings.TrimSpace(q.Get("action")),
		ResourceType: strings.TrimSpace(q.Get("resource_type")),
		ResourceID:   strings.TrimSpace(q.Get("resource_id")),
		Limit:        limit,
		Offset:       offset,
	})
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	WriteJSON(w, http.StatusOK, PageResponse[*domain.AuditLog]{Items: items, Total: len(items), Limit: limit, Offset: offset})
}

func (s *Server) handleAdminSystemStatus(w http.ResponseWriter, r *http.Request) {
	dbStats, err := s.store.DBStats(r.Context())
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	icmpAvail, icmpReason := s.registry.ICMPCapability()
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	WriteJSON(w, http.StatusOK, map[string]any{
		"version":               s.cfg.AppVersion,
		"uptime_sec":            int64(time.Since(s.startedAt).Seconds()),
		"go_version":            runtime.Version(),
		"goroutines":            runtime.NumGoroutine(),
		"heap_alloc_bytes":      mem.HeapAlloc,
		"scheduler_queue_depth": s.sched.QueueDepth(),
		"scheduler_active":      s.sched.ActiveWorkers(),
		"sse_subscribers":       s.hub.SubscriberCount(),
		"sse_last_event_id":     s.hub.LastID(),
		"icmp_available":        icmpAvail,
		"icmp_reason":           icmpReason,
		"docker_probe_enabled":  s.cfg.EnableDockerProbe,
		"db":                    dbStats,
	})
}

func (s *Server) handleAdminBackup(w http.ResponseWriter, r *http.Request) {
	filename := "anbo-backup-" + time.Now().UTC().Format("20060102-150405") + ".db"
	dest := filepath.Join(s.cfg.DataDir, "backups", filename)
	if err := s.store.VacuumInto(r.Context(), dest); err != nil {
		WriteDomainError(w, r, err)
		return
	}
	s.audit(r, "admin.backup_created", "system", filename, map[string]any{"path": dest})
	WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "file": filename, "path": dest})
}
