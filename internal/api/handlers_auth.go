package api

import (
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"anbo-alert/internal/auth"
	"anbo-alert/internal/crypto"
	"anbo-alert/internal/domain"
)

type loginRequest struct {
	Username      string `json:"username"`
	Password      string `json:"password"`
	DeviceName    string `json:"device_name"`
	Platform      string `json:"platform"` // web | ios | api
	ClientVersion string `json:"client_version"`
}

type tokenResponse struct {
	AccessToken      string       `json:"access_token"`
	TokenType        string       `json:"token_type"`
	ExpiresAt        time.Time    `json:"expires_at"`
	RefreshToken     string       `json:"refresh_token"`
	RefreshExpiresAt time.Time    `json:"refresh_expires_at"`
	SessionID        string       `json:"session_id"`
	User             *domain.User `json:"user"`
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if err := DecodeJSON(w, r, &req); err != nil {
		WriteProblem(w, r, http.StatusBadRequest, "invalid_json", "Bad Request", err.Error())
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if req.Username == "" || req.Password == "" {
		WriteProblem(w, r, http.StatusBadRequest, "invalid_input", "Bad Request", "username and password are required")
		return
	}
	user, err := s.store.GetUserByUsername(r.Context(), req.Username)
	if err != nil {
		WriteProblem(w, r, http.StatusUnauthorized, "invalid_credentials", "Unauthorized", "invalid username or password")
		return
	}
	if !user.Active {
		WriteProblem(w, r, http.StatusForbidden, "account_disabled", "Forbidden", "account has been disabled by administrator")
		return
	}
	ok, err := auth.VerifyPassword(req.Password, user.PasswordHash)
	if err != nil || !ok {
		WriteProblem(w, r, http.StatusUnauthorized, "invalid_credentials", "Unauthorized", "invalid username or password")
		return
	}

	rawRefresh, err := crypto.RandomToken(32)
	if err != nil {
		WriteProblem(w, r, http.StatusInternalServerError, "internal_error", "Internal Server Error", "failed to generate session token")
		return
	}
	now := time.Now().UTC()
	platform := strings.ToLower(strings.TrimSpace(req.Platform))
	if platform != "web" && platform != "ios" && platform != "api" {
		platform = "web"
	}
	deviceName := strings.TrimSpace(req.DeviceName)
	if deviceName == "" {
		deviceName = platform + "-client"
	}
	sess := &domain.Session{
		ID:               uuid.NewString(),
		UserID:           user.ID,
		RefreshTokenHash: crypto.SHA256Hex(rawRefresh),
		DeviceName:       deviceName,
		Platform:         platform,
		ClientVersion:    strings.TrimSpace(req.ClientVersion),
		IP:               ClientIP(r, s.cfg.TrustProxyCIDRs),
		UserAgent:        r.UserAgent(),
		ExpiresAt:        now.Add(s.cfg.RefreshTokenTTL),
		LastSeenAt:       now,
		CreatedAt:        now,
	}
	if err := s.store.CreateSession(r.Context(), sess); err != nil {
		WriteDomainError(w, r, err)
		return
	}
	access, accessExp, err := s.auth.IssueAccessToken(user, sess.ID, 1)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	_ = s.store.TouchLastLogin(r.Context(), user.ID, now)
	user.LastLoginAt = &now

	s.setRefreshCookie(w, r, rawRefresh, sess.ExpiresAt)
	_ = s.store.InsertAuditLog(r.Context(), &domain.AuditLog{
		UserID:       user.ID,
		Username:     user.Username,
		Action:       "auth.login",
		ResourceType: "session",
		ResourceID:   sess.ID,
		Meta:         map[string]any{"platform": platform, "device_name": deviceName},
		IP:           sess.IP,
		CreatedAt:    now,
	})

	WriteJSON(w, http.StatusOK, tokenResponse{
		AccessToken:      access,
		TokenType:        "Bearer",
		ExpiresAt:        accessExp,
		RefreshToken:     rawRefresh,
		RefreshExpiresAt: sess.ExpiresAt,
		SessionID:        sess.ID,
		User:             user,
	})
}

type refreshRequest struct {
	RefreshToken string `json:"refresh_token"`
}

func (s *Server) handleRefresh(w http.ResponseWriter, r *http.Request) {
	var req refreshRequest
	_ = DecodeJSON(w, r, &req)
	rawRefresh := strings.TrimSpace(req.RefreshToken)
	if rawRefresh == "" {
		if c, err := r.Cookie(s.cfg.CookieName); err == nil {
			rawRefresh = strings.TrimSpace(c.Value)
		}
	}
	if rawRefresh == "" {
		WriteProblem(w, r, http.StatusUnauthorized, "missing_refresh", "Unauthorized", "refresh token is required")
		return
	}
	now := time.Now().UTC()
	sess, err := s.store.GetSessionByTokenHash(r.Context(), crypto.SHA256Hex(rawRefresh))
	if err != nil || sess.RevokedAt != nil || now.After(sess.ExpiresAt) {
		s.clearRefreshCookie(w, r)
		WriteProblem(w, r, http.StatusUnauthorized, "invalid_refresh", "Unauthorized", "refresh token is invalid or expired")
		return
	}
	user, err := s.store.GetUserByID(r.Context(), sess.UserID)
	if err != nil || !user.Active {
		WriteProblem(w, r, http.StatusUnauthorized, "account_disabled", "Unauthorized", "account is inactive")
		return
	}
	access, accessExp, err := s.auth.IssueAccessToken(user, sess.ID, 1)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	_ = s.store.TouchSession(r.Context(), sess.ID, now, ClientIP(r, s.cfg.TrustProxyCIDRs))
	WriteJSON(w, http.StatusOK, tokenResponse{
		AccessToken:      access,
		TokenType:        "Bearer",
		ExpiresAt:        accessExp,
		RefreshToken:     rawRefresh,
		RefreshExpiresAt: sess.ExpiresAt,
		SessionID:        sess.ID,
		User:             user,
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	sessID := CurrentSessionID(r)
	if sessID != "" {
		_ = s.store.RevokeSession(r.Context(), sessID)
		s.audit(r, "auth.logout", "session", sessID, nil)
	}
	s.clearRefreshCookie(w, r)
	WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleGetMe(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	WriteJSON(w, http.StatusOK, u)
}

type updateMeRequest struct {
	DisplayName *string `json:"display_name"`
	Email       *string `json:"email"`
	Timezone    *string `json:"timezone"`
}

func (s *Server) handleUpdateMe(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	var req updateMeRequest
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
	if req.Timezone != nil && strings.TrimSpace(*req.Timezone) != "" {
		u.Timezone = strings.TrimSpace(*req.Timezone)
	}
	u.UpdatedAt = time.Now().UTC()
	if err := s.store.UpdateUser(r.Context(), u); err != nil {
		WriteDomainError(w, r, err)
		return
	}
	WriteJSON(w, http.StatusOK, u)
}

type changePasswordRequest struct {
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	var req changePasswordRequest
	if err := DecodeJSON(w, r, &req); err != nil {
		WriteProblem(w, r, http.StatusBadRequest, "invalid_json", "Bad Request", err.Error())
		return
	}
	if len(req.NewPassword) < 8 {
		WriteProblem(w, r, http.StatusBadRequest, "weak_password", "Bad Request", "new password must be at least 8 characters")
		return
	}
	ok, err := auth.VerifyPassword(req.CurrentPassword, u.PasswordHash)
	if err != nil || !ok {
		WriteProblem(w, r, http.StatusUnauthorized, "invalid_credentials", "Unauthorized", "current password is incorrect")
		return
	}
	hash, err := auth.HashPassword(req.NewPassword)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	if err := s.store.UpdateUserPassword(r.Context(), u.ID, hash, false); err != nil {
		WriteDomainError(w, r, err)
		return
	}
	s.audit(r, "auth.password_changed", "user", u.ID, nil)
	WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleListSessions(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	items, err := s.store.ListUserSessions(r.Context(), u.ID, false)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"items": items, "current_session_id": CurrentSessionID(r)})
}

func (s *Server) handleRevokeSession(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	id := chi.URLParam(r, "id")
	sess, err := s.store.GetSessionByID(r.Context(), id)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	if sess.UserID != u.ID && u.Role != domain.RoleAdmin {
		WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "cannot revoke another user's session")
		return
	}
	if err := s.store.RevokeSession(r.Context(), id); err != nil {
		WriteDomainError(w, r, err)
		return
	}
	s.audit(r, "auth.session_revoked", "session", id, nil)
	WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleListAPIKeys(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	items, err := s.store.ListUserAPIKeys(r.Context(), u.ID)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

type createAPIKeyRequest struct {
	Name      string     `json:"name"`
	Scopes    []string   `json:"scopes"`
	ExpiresAt *time.Time `json:"expires_at"`
}

func (s *Server) handleCreateAPIKey(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	var req createAPIKeyRequest
	if err := DecodeJSON(w, r, &req); err != nil {
		WriteProblem(w, r, http.StatusBadRequest, "invalid_json", "Bad Request", err.Error())
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		WriteProblem(w, r, http.StatusBadRequest, "invalid_input", "Bad Request", "name is required")
		return
	}
	secret, err := crypto.RandomToken(24)
	if err != nil {
		WriteDomainError(w, r, err)
		return
	}
	plainKey := "anbo_" + secret
	prefix := plainKey
	if len(prefix) > 12 {
		prefix = prefix[:12]
	}
	key := &domain.APIKey{
		ID:        uuid.NewString(),
		UserID:    u.ID,
		Name:      req.Name,
		KeyPrefix: prefix,
		KeyHash:   crypto.SHA256Hex(plainKey),
		Scopes:    req.Scopes,
		ExpiresAt: req.ExpiresAt,
		CreatedAt: time.Now().UTC(),
	}
	if err := s.store.CreateAPIKey(r.Context(), key); err != nil {
		WriteDomainError(w, r, err)
		return
	}
	s.audit(r, "auth.api_key_created", "api_key", key.ID, map[string]any{"name": key.Name, "prefix": prefix})
	WriteJSON(w, http.StatusCreated, map[string]any{
		"api_key": key,
		"token":   plainKey, // shown once only!
	})
}

func (s *Server) handleRevokeAPIKey(w http.ResponseWriter, r *http.Request) {
	u := CurrentUser(r)
	id := chi.URLParam(r, "id")
	if err := s.store.RevokeAPIKey(r.Context(), id, u.ID); err != nil {
		WriteDomainError(w, r, err)
		return
	}
	s.audit(r, "auth.api_key_revoked", "api_key", id, nil)
	WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
}
