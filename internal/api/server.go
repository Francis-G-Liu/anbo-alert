package api

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/go-chi/cors"

	"anbo-alert/internal/auth"
	"anbo-alert/internal/config"
	"anbo-alert/internal/domain"
	"anbo-alert/internal/events"
	"anbo-alert/internal/notify/bark"
	"anbo-alert/internal/notify/dispatcher"
	"anbo-alert/internal/probe"
	"anbo-alert/internal/scheduler"
	"anbo-alert/internal/store"
)

// Server wires the complete Anbo Alert HTTP API (/api/v1).
type Server struct {
	cfg       *config.Config
	store     *store.Store
	auth      *auth.Manager
	registry  *probe.Registry
	hub       *events.Hub
	bark      *bark.Client
	disp      *dispatcher.Dispatcher
	sched     *scheduler.Scheduler
	startedAt time.Time

	authLim      *ipRateLimiter
	heartbeatLim *ipRateLimiter
	testPushLim  *ipRateLimiter

	apiRouter chi.Router
}

// NewServer constructs an API Server instance.
func NewServer(
	cfg *config.Config,
	st *store.Store,
	authMgr *auth.Manager,
	registry *probe.Registry,
	hub *events.Hub,
	barkClient *bark.Client,
	disp *dispatcher.Dispatcher,
	sched *scheduler.Scheduler,
) *Server {
	return &Server{
		cfg:          cfg,
		store:        st,
		auth:         authMgr,
		registry:     registry,
		hub:          hub,
		bark:         barkClient,
		disp:         disp,
		sched:        sched,
		startedAt:    time.Now().UTC(),
		authLim:      newIPRateLimiter(cfg.AuthRatePerMin),
		heartbeatLim: newIPRateLimiter(cfg.HeartbeatRatePerMin),
		testPushLim:  newIPRateLimiter(cfg.TestPushRatePerMin),
	}
}

// Router builds the chi HTTP handler with all middleware and routes.
func (s *Server) Router() http.Handler {
	r := chi.NewRouter()
	r.Use(middleware.RequestID)
	r.Use(middleware.Recoverer)
	r.Use(middleware.Compress(5, "text/html", "text/css", "text/javascript", "application/javascript", "application/json", "image/svg+xml"))
	r.Use(securityHeaders)

	if len(s.cfg.CORSAllowedOrigins) > 0 {
		r.Use(cors.Handler(cors.Options{
			AllowedOrigins:   s.cfg.CORSAllowedOrigins,
			AllowedMethods:   []string{"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"},
			AllowedHeaders:   []string{"Accept", "Authorization", "Content-Type", "Last-Event-ID", "Mcp-Session-Id", "MCP-Protocol-Version"},
			ExposedHeaders:   []string{"ETag", "X-Request-ID", "Mcp-Session-Id"},
			AllowCredentials: true,
			MaxAge:           300,
		}))
	}

	// Unauthenticated infrastructure endpoints
	r.Get("/healthz", s.handleHealthz)
	r.Get("/readyz", s.handleReadyz)

	// Built-in stateless MCP Streamable HTTP endpoint (authenticated via API Key / Bearer JWT)
	r.Route("/mcp", s.registerMCPRoutes)

	r.Route("/api/v1", func(r chi.Router) {
		r.Get("/meta", s.handleMeta)
		r.Get("/openapi.json", s.handleOpenAPI)
		r.Route("/mcp", s.registerMCPRoutes)

		// Passive heartbeat endpoint (authenticated by secret token in path)
		r.With(s.limitByIP(s.heartbeatLim)).Get("/heartbeat/{token}", s.handlePassiveHeartbeat)
		r.With(s.limitByIP(s.heartbeatLim)).Post("/heartbeat/{token}", s.handlePassiveHeartbeat)

		// Auth (NOTE: NO /auth/register route — internal accounts are admin-provisioned only!)
		r.Route("/auth", func(r chi.Router) {
			r.With(s.limitByIP(s.authLim)).Post("/login", s.handleLogin)
			r.With(s.limitByIP(s.authLim)).Post("/refresh", s.handleRefresh)

			r.Group(func(r chi.Router) {
				r.Use(s.authenticate)
				r.Post("/logout", s.handleLogout)
				r.Get("/me", s.handleGetMe)
				r.Put("/me", s.handleUpdateMe)
				r.Put("/password", s.handleChangePassword)
				r.Get("/sessions", s.handleListSessions)
				r.Delete("/sessions/{id}", s.handleRevokeSession)
				r.With(requirePerm(domain.PermAPIKeysManage)).Get("/api-keys", s.handleListAPIKeys)
				r.With(requirePerm(domain.PermAPIKeysManage)).Post("/api-keys", s.handleCreateAPIKey)
				r.With(requirePerm(domain.PermAPIKeysManage)).Delete("/api-keys/{id}", s.handleRevokeAPIKey)
			})
		})

		// Authenticated application routes
		r.Group(func(r chi.Router) {
			r.Use(s.authenticate)

			// Catalogs & Overview
			r.Get("/probes/catalog", s.handleProbesCatalog)
			r.Get("/bark/catalog", s.handleBarkCatalog)
			r.Get("/dashboard/summary", s.handleDashboardSummary)
			r.Get("/events/stream", s.handleSSEStream)

			// Reserved iPhone / Mobile client routes (implemented cleanly!)
			r.Get("/mobile/bootstrap", s.handleMobileBootstrap)
			r.Post("/devices/register", s.handleRegisterDevice)
			r.Get("/devices", s.handleListDevices)
			r.Delete("/devices/{id}", s.handleDeleteDevice)

			// Groups
			r.Route("/groups", func(r chi.Router) {
				r.Get("/", s.handleListGroups)
				r.Post("/", s.handleCreateGroup)
				r.Get("/{id}", s.handleGetGroup)
				r.Patch("/{id}", s.handleUpdateGroup)
				r.Delete("/{id}", s.handleDeleteGroup)
			})

			// Nodes (Servers)
			r.Route("/nodes", func(r chi.Router) {
				r.Get("/", s.handleListNodes)
				r.Post("/", s.handleCreateNode)
				r.Get("/{id}", s.handleGetNode)
				r.Patch("/{id}", s.handleUpdateNode)
				r.Delete("/{id}", s.handleDeleteNode)
				r.Get("/{id}/monitors", s.handleListNodeMonitors)
				r.Post("/{id}/pause", s.handleSetNodePaused(true))
				r.Post("/{id}/resume", s.handleSetNodePaused(false))
			})

			// Monitors (Services)
			r.Route("/monitors", func(r chi.Router) {
				r.Get("/", s.handleListMonitors)
				r.Post("/", s.handleCreateMonitor)
				r.Get("/{id}", s.handleGetMonitor)
				r.Patch("/{id}", s.handleUpdateMonitor)
				r.Delete("/{id}", s.handleDeleteMonitor)
				r.Post("/{id}/pause", s.handleSetMonitorPaused(true))
				r.Post("/{id}/resume", s.handleSetMonitorPaused(false))
				r.Post("/{id}/check-now", s.handleCheckNow)
				r.Get("/{id}/checks", s.handleMonitorChecks)
				r.Get("/{id}/metrics", s.handleMonitorMetrics)
				r.Post("/{id}/rotate-heartbeat-token", s.handleRotateHeartbeatToken)
			})

			// Incidents
			r.Route("/incidents", func(r chi.Router) {
				r.Get("/", s.handleListIncidents)
				r.Get("/{id}", s.handleGetIncident)
				r.Post("/{id}/ack", s.handleAckIncident)
				r.Post("/{id}/resolve", s.handleResolveIncident)
				r.Get("/{id}/notifications", s.handleIncidentNotifications)
			})

			// Maintenance Windows
			r.Route("/maintenance", func(r chi.Router) {
				r.Use(requirePerm(domain.PermMaintenanceManage))
				r.Get("/", s.handleListMaintenance)
				r.Post("/", s.handleCreateMaintenance)
				r.Get("/{id}", s.handleGetMaintenance)
				r.Patch("/{id}", s.handleUpdateMaintenance)
				r.Delete("/{id}", s.handleDeleteMaintenance)
			})

			// Bark Channels
			r.Route("/bark-channels", func(r chi.Router) {
				r.Use(requirePerm(domain.PermBarkManage))
				r.Get("/", s.handleListBarkChannels)
				r.Post("/", s.handleCreateBarkChannel)
				r.Get("/{id}", s.handleGetBarkChannel)
				r.Patch("/{id}", s.handleUpdateBarkChannel)
				r.Delete("/{id}", s.handleDeleteBarkChannel)
				r.With(s.limitByIP(s.testPushLim)).Post("/{id}/test", s.handleTestBarkChannel)
				r.Post("/{id}/recall", s.handleRecallBarkMessage)
			})

			// Alert Rules & Notification Logs
			r.Route("/alert-rules", func(r chi.Router) {
				r.Use(requirePerm(domain.PermAlertsManage))
				r.Get("/", s.handleListAlertRules)
				r.Post("/", s.handleCreateAlertRule)
				r.Post("/preview", s.handlePreviewAlertTemplate)
				r.Get("/{id}", s.handleGetAlertRule)
				r.Patch("/{id}", s.handleUpdateAlertRule)
				r.Delete("/{id}", s.handleDeleteAlertRule)
			})
			r.Get("/notifications", s.handleListNotifications)
			r.Post("/notifications/{id}/retry", s.handleRetryNotification)

			// Clash / Mihomo Proxy Subscriptions, Latency & Speed Testing
			r.Route("/clash", func(r chi.Router) {
				r.Use(requirePerm(domain.PermClashManage))
				r.Get("/protocols", s.handleClashProtocols)
				r.Post("/test-ad-hoc", s.handleTestClashAdHoc)
				r.Get("/subscriptions", s.handleListClashSubscriptions)
				r.Post("/subscriptions", s.handleCreateClashSubscription)
				r.Get("/subscriptions/{id}", s.handleGetClashSubscription)
				r.Patch("/subscriptions/{id}", s.handleUpdateClashSubscription)
				r.Delete("/subscriptions/{id}", s.handleDeleteClashSubscription)
				r.Post("/subscriptions/{id}/sync", s.handleSyncClashSubscription)
				r.Post("/subscriptions/{id}/test", s.handleTestClashSubscription)
				r.Get("/nodes", s.handleListClashNodes)
				r.Get("/nodes/{id}", s.handleGetClashNode)
				r.Delete("/nodes/{id}", s.handleDeleteClashNode)
				r.Post("/nodes/{id}/test", s.handleTestClashNode)
				r.Post("/nodes/{id}/promote", s.handlePromoteClashNode)
			})

			// Resource Grants (accessible to admins AND delegated owners with grants.manage)
			r.Route("/grants", func(r chi.Router) {
				r.Get("/", s.handleListGrants)
				r.Post("/", s.handleCreateGrant)
				r.Delete("/{id}", s.handleDeleteGrant)
			})

			// Admin & Governance Routes
			r.Route("/admin", func(r chi.Router) {
				r.With(requirePerm(domain.PermUsersRead)).Get("/users", s.handleAdminListUsers)
				r.With(requirePerm(domain.PermUsersRead)).Get("/users/{id}", s.handleAdminGetUser)
				r.With(requirePerm(domain.PermUsersRead)).Get("/users/{id}/effective-access", s.handleAdminEffectiveAccess)

				r.With(requireAdmin).Post("/users", s.handleAdminCreateUser)
				r.With(requireAdmin).Patch("/users/{id}", s.handleAdminUpdateUser)
				r.With(requireAdmin).Delete("/users/{id}", s.handleAdminDeleteUser)
				r.With(requireAdmin).Put("/users/{id}/permissions", s.handleAdminUpdatePermissions)
				r.With(requireAdmin).Post("/users/{id}/reset-password", s.handleAdminResetPassword)
				r.With(requireAdmin).Post("/users/{id}/revoke-sessions", s.handleAdminRevokeSessions)

				// Alias admin/grants for convenience
				r.Get("/grants", s.handleListGrants)
				r.Post("/grants", s.handleCreateGrant)
				r.Delete("/grants/{id}", s.handleDeleteGrant)

				r.With(requireAdmin).Post("/resources/transfer-ownership", s.handleAdminTransferOwnership)
				r.With(requirePerm(domain.PermSettingsRead)).Get("/settings", s.handleAdminGetSettings)
				r.With(requirePerm(domain.PermSettingsManage)).Put("/settings", s.handleAdminPutSettings)
				r.With(requirePerm(domain.PermAuditRead)).Get("/audit-logs", s.handleAdminAuditLogs)
				r.With(requireAdmin).Get("/system-status", s.handleAdminSystemStatus)
				r.With(requireAdmin).Post("/backup", s.handleAdminBackup)
			})
		})
	})

	// Optional SPA static serving (single-container WebUI + API deployment)
	if s.cfg.StaticDir != "" {
		if info, err := os.Stat(s.cfg.StaticDir); err == nil && info.IsDir() {
			fileSrv := http.FileServer(http.Dir(s.cfg.StaticDir))
			indexFile := filepath.Join(s.cfg.StaticDir, "index.html")
			r.NotFound(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasPrefix(r.URL.Path, "/api/") || r.URL.Path == "/healthz" || r.URL.Path == "/readyz" {
					WriteProblem(w, r, http.StatusNotFound, "not_found", "Not Found", "API endpoint does not exist")
					return
				}
				cleanPath := filepath.Clean(strings.TrimPrefix(r.URL.Path, "/"))
				if cleanPath != "." && cleanPath != "" {
					full := filepath.Join(s.cfg.StaticDir, cleanPath)
					if rel, err := filepath.Rel(s.cfg.StaticDir, full); err == nil && !strings.HasPrefix(rel, "..") {
						if fi, err := os.Stat(full); err == nil && !fi.IsDir() {
							// Override API no-store for immutable hashed assets
							if strings.HasPrefix(cleanPath, "assets/") {
								w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
							}
							fileSrv.ServeHTTP(w, r)
							return
						}
					}
				}
				if rawHTML, err := os.ReadFile(indexFile); err == nil {
					w.Header().Set("Content-Type", "text/html; charset=utf-8")
					w.Header().Set("Cache-Control", "no-cache")
					if s.cfg.BasePath != "" {
						bpJSON, _ := json.Marshal(s.cfg.BasePath)
						inject := "<head><script>window.__ANBO_BASE_PATH__=" + string(bpJSON) + ";</script>"
						rawHTML = []byte(strings.Replace(string(rawHTML), "<head>", inject, 1))
					}
					_, _ = w.Write(rawHTML)
					return
				}
				http.NotFound(w, r)
			})
			s.apiRouter = r
			return s.wrapBasePath(r)
		}
	}

	// Explicit 404 RFC 9457 Problem response for unknown API routes
	r.NotFound(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			WriteProblem(w, r, http.StatusNotFound, "not_found", "Not Found", "API endpoint does not exist")
			return
		}
		http.NotFound(w, r)
	})

	s.apiRouter = r
	return s.wrapBasePath(r)
}

// wrapBasePath lets the server work cleanly under an optional URL prefix (e.g. /anbo),
// whether the reverse proxy (like Tailscale Serve --set-path) strips the prefix or keeps it.
func (s *Server) wrapBasePath(next http.Handler) http.Handler {
	bp := s.cfg.BasePath
	if bp == "" {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == bp {
			target := bp + "/"
			if r.URL.RawQuery != "" {
				target += "?" + r.URL.RawQuery
			}
			http.Redirect(w, r, target, http.StatusPermanentRedirect)
			return
		}
		if strings.HasPrefix(r.URL.Path, bp+"/") {
			cloned := r.Clone(r.Context())
			cloned.URL.Path = strings.TrimPrefix(r.URL.Path, bp)
			next.ServeHTTP(w, cloned)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	WriteJSON(w, http.StatusOK, map[string]any{"status": "ok", "time": time.Now().UTC()})
}

func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := s.store.DB().PingContext(ctx); err != nil {
		WriteProblem(w, r, http.StatusServiceUnavailable, "db_unavailable", "Service Unavailable", "database ping failed")
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"status": "ready"})
}

func (s *Server) handleMeta(w http.ResponseWriter, _ *http.Request) {
	icmpAvail, icmpReason := s.registry.ICMPCapability()
	WriteJSON(w, http.StatusOK, map[string]any{
		"name":                 s.cfg.AppName,
		"version":              s.cfg.AppVersion,
		"api_version":          "v1",
		"self_registration":    false,
		"public_base_url":      s.cfg.PublicBaseURL,
		"base_path":            s.cfg.BasePath,
		"icmp_available":       icmpAvail,
		"icmp_reason":          icmpReason,
		"docker_probe_enabled": s.cfg.EnableDockerProbe,
		"protocols_count":      len(domain.AllMonitorTypes),
		"deep_link_scheme":     "anboalert://",
		"openapi_url":          "/api/v1/openapi.json",
		"mcp_url":              "/mcp",
		"min_ios_version":      "1.0.0",
	})
}
