package api

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"anbo-alert/internal/crypto"
	"anbo-alert/internal/domain"
)

type ctxKey string

const (
	ctxKeyUser      ctxKey = "anbo_user"
	ctxKeySessionID ctxKey = "anbo_session_id"
	ctxKeyAPIKey    ctxKey = "anbo_api_key"
)

// CurrentUser extracts the authenticated user from request context.
func CurrentUser(r *http.Request) *domain.User {
	if u, ok := r.Context().Value(ctxKeyUser).(*domain.User); ok {
		return u
	}
	return nil
}

// CurrentSessionID extracts the authenticated session ID (empty if authenticated via API key).
func CurrentSessionID(r *http.Request) string {
	if s, ok := r.Context().Value(ctxKeySessionID).(string); ok {
		return s
	}
	return ""
}

// CurrentAPIKey extracts the authenticated API key if present.
func CurrentAPIKey(r *http.Request) *domain.APIKey {
	if k, ok := r.Context().Value(ctxKeyAPIKey).(*domain.APIKey); ok {
		return k
	}
	return nil
}

func (s *Server) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawToken := extractBearerToken(r)
		if rawToken == "" {
			WriteProblem(w, r, http.StatusUnauthorized, "unauthorized", "Unauthorized", "missing bearer token")
			return
		}

		// API key path (prefix anbo_...)
		if strings.HasPrefix(rawToken, "anbo_") {
			hash := crypto.SHA256Hex(rawToken)
			key, err := s.store.GetAPIKeyByHash(r.Context(), hash)
			if err != nil || key.RevokedAt != nil {
				WriteProblem(w, r, http.StatusUnauthorized, "invalid_api_key", "Unauthorized", "invalid or revoked API key")
				return
			}
			if key.ExpiresAt != nil && time.Now().UTC().After(*key.ExpiresAt) {
				WriteProblem(w, r, http.StatusUnauthorized, "expired_api_key", "Unauthorized", "API key has expired")
				return
			}
			user, err := s.store.GetUserByID(r.Context(), key.UserID)
			if err != nil || !user.Active {
				WriteProblem(w, r, http.StatusUnauthorized, "account_disabled", "Unauthorized", "account is inactive or missing")
				return
			}
			_ = s.store.TouchAPIKey(r.Context(), key.ID, time.Now().UTC())
			ctx := context.WithValue(r.Context(), ctxKeyUser, user)
			ctx = context.WithValue(ctx, ctxKeyAPIKey, key)
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}

		// JWT access token path
		claims, err := s.auth.VerifyAccessToken(rawToken)
		if err != nil {
			WriteProblem(w, r, http.StatusUnauthorized, "invalid_token", "Unauthorized", "invalid or expired access token")
			return
		}
		if claims.SessionID != "" {
			sess, err := s.store.GetSessionByID(r.Context(), claims.SessionID)
			if err != nil || sess.RevokedAt != nil || time.Now().UTC().After(sess.ExpiresAt) {
				WriteProblem(w, r, http.StatusUnauthorized, "session_revoked", "Unauthorized", "session is revoked or expired")
				return
			}
		}
		user, err := s.store.GetUserByID(r.Context(), claims.UserID)
		if err != nil || !user.Active {
			WriteProblem(w, r, http.StatusUnauthorized, "account_disabled", "Unauthorized", "account is inactive or missing")
			return
		}
		ctx := context.WithValue(r.Context(), ctxKeyUser, user)
		ctx = context.WithValue(ctx, ctxKeySessionID, claims.SessionID)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func extractBearerToken(r *http.Request) string {
	authz := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(strings.ToLower(authz), "bearer ") {
		return strings.TrimSpace(authz[7:])
	}
	// Allow query token ONLY for EventSource SSE streams where browsers cannot set Authorization header easily.
	if r.URL.Path == "/api/v1/events/stream" || strings.HasSuffix(r.URL.Path, "/api/v1/events/stream") {
		if q := strings.TrimSpace(r.URL.Query().Get("access_token")); q != "" {
			return q
		}
	}
	return ""
}

func requirePerm(perm string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			u := CurrentUser(r)
			if u == nil || !domain.HasPermission(u.Role, u.Permissions, perm) {
				WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "missing required permission: "+perm)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func requireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u := CurrentUser(r)
		if u == nil || u.Role != domain.RoleAdmin {
			WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", "administrator role required")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// ipRateLimiter is a lightweight per-key token bucket limiter.
type ipRateLimiter struct {
	mu       sync.Mutex
	limiters map[string]*limiterEntry
	rate     rate.Limit
	burst    int
}

type limiterEntry struct {
	lim      *rate.Limiter
	lastSeen time.Time
}

func newIPRateLimiter(perMin int) *ipRateLimiter {
	if perMin < 1 {
		perMin = 1
	}
	burst := perMin
	if burst > 30 {
		burst = 30
	}
	return &ipRateLimiter{
		limiters: make(map[string]*limiterEntry),
		rate:     rate.Limit(float64(perMin) / 60.0),
		burst:    burst,
	}
}

func (l *ipRateLimiter) Allow(key string) bool {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.limiters) > 4096 {
		for k, v := range l.limiters {
			if now.Sub(v.lastSeen) > 10*time.Minute {
				delete(l.limiters, k)
			}
		}
	}
	entry, ok := l.limiters[key]
	if !ok {
		entry = &limiterEntry{lim: rate.NewLimiter(l.rate, l.burst)}
		l.limiters[key] = entry
	}
	entry.lastSeen = now
	return entry.lim.Allow()
}

func (s *Server) limitByIP(lim *ipRateLimiter) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ip := ClientIP(r, s.cfg.TrustProxyCIDRs)
			if !lim.Allow(ip) {
				WriteProblem(w, r, http.StatusTooManyRequests, "rate_limited", "Too Many Requests", "rate limit exceeded, please retry later")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func (s *Server) audit(r *http.Request, action, resourceType, resourceID string, meta map[string]any) {
	u := CurrentUser(r)
	entry := &domain.AuditLog{
		Action:       action,
		ResourceType: resourceType,
		ResourceID:   resourceID,
		Meta:         meta,
		IP:           ClientIP(r, s.cfg.TrustProxyCIDRs),
		CreatedAt:    time.Now().UTC(),
	}
	if u != nil {
		entry.UserID = u.ID
		entry.Username = u.Username
	}
	_ = s.store.InsertAuditLog(r.Context(), entry)
}

func (s *Server) setRefreshCookie(w http.ResponseWriter, r *http.Request, token string, expiresAt time.Time) {
	secure := false
	switch s.cfg.CookieSecure {
	case "true":
		secure = true
	case "auto":
		secure = IsHTTPS(r, s.cfg.TrustProxyCIDRs)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     s.cfg.CookieName,
		Value:    token,
		Path:     s.cfg.BasePath + "/api/v1/auth",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
		Expires:  expiresAt,
	})
}

func (s *Server) clearRefreshCookie(w http.ResponseWriter, r *http.Request) {
	secure := false
	switch s.cfg.CookieSecure {
	case "true":
		secure = true
	case "auto":
		secure = IsHTTPS(r, s.cfg.TrustProxyCIDRs)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     s.cfg.CookieName,
		Value:    "",
		Path:     s.cfg.BasePath + "/api/v1/auth",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}
