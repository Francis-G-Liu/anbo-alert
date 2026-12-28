package api

import (
	"net/http"
)

// OpenAPISpec returns the OpenAPI 3.1 contract for Anbo Alert WebUI and iPhone clients.
func (s *Server) OpenAPISpec() map[string]any {
	return map[string]any{
		"openapi": "3.1.0",
		"info": map[string]any{
			"title":       s.cfg.AppName + " API",
			"version":     s.cfg.AppVersion,
			"description": "Internal multi-user server, node, and service uptime monitoring API with full Bark notification support, cascading RBAC/service grants, SSE live updates, 23 real protocol probes (including full Clash/Mihomo encrypted proxy protocols), and subscription latency/speed testing. No public self-registration is exposed.",
		},
		"servers": []map[string]any{
			{"url": s.cfg.PublicBaseURL, "description": "Configured Public / Tailscale Base URL"},
		},
		"components": map[string]any{
			"securitySchemes": map[string]any{
				"bearerAuth": map[string]any{
					"type":         "http",
					"scheme":       "bearer",
					"bearerFormat": "JWT or anbo_* API Key",
				},
			},
			"schemas": map[string]any{
				"Problem": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"type":     map[string]any{"type": "string"},
						"title":    map[string]any{"type": "string"},
						"status":   map[string]any{"type": "integer"},
						"detail":   map[string]any{"type": "string"},
						"code":     map[string]any{"type": "string"},
						"instance": map[string]any{"type": "string"},
					},
				},
				"LoginRequest": map[string]any{
					"type":     "object",
					"required": []string{"username", "password"},
					"properties": map[string]any{
						"username":       map[string]any{"type": "string"},
						"password":       map[string]any{"type": "string"},
						"device_name":    map[string]any{"type": "string"},
						"platform":       map[string]any{"type": "string", "enum": []string{"web", "ios", "api"}},
						"client_version": map[string]any{"type": "string"},
					},
				},
				"BarkDefaults": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"level":              map[string]any{"type": "string", "enum": []string{"passive", "active", "timeSensitive", "critical"}},
						"volume":             map[string]any{"type": "integer", "minimum": 0, "maximum": 10},
						"call":               map[string]any{"type": "integer", "enum": []int{0, 1}},
						"sound":              map[string]any{"type": "string"},
						"soundUrl":           map[string]any{"type": "string"},
						"icon":               map[string]any{"type": "string"},
						"image":              map[string]any{"type": "string"},
						"group":              map[string]any{"type": "string"},
						"badge_mode":         map[string]any{"type": "string", "enum": []string{"none", "fixed", "open_incidents"}},
						"badge":              map[string]any{"type": "integer"},
						"url":                map[string]any{"type": "string"},
						"action":             map[string]any{"type": "string", "enum": []string{"", "none"}},
						"copy":               map[string]any{"type": "string"},
						"autoCopy":           map[string]any{"type": "integer", "enum": []int{0, 1}},
						"isArchive":          map[string]any{"type": "integer", "enum": []int{0, 1}},
						"ttl":                map[string]any{"type": "integer"},
						"use_markdown":       map[string]any{"type": "boolean"},
						"recall_on_recovery": map[string]any{"type": "boolean"},
						"update_same_id":     map[string]any{"type": "boolean"},
					},
				},
				"CreateGrantRequest": map[string]any{
					"type":     "object",
					"required": []string{"user_id", "resource_type", "resource_id", "access_level"},
					"properties": map[string]any{
						"user_id":       map[string]any{"type": "string"},
						"resource_type": map[string]any{"type": "string", "enum": []string{"group", "node", "monitor"}},
						"resource_id":   map[string]any{"type": "string"},
						"access_level":  map[string]any{"type": "string", "enum": []string{"view", "operate", "manage"}},
						"expires_at":    map[string]any{"type": "string", "format": "date-time"},
						"note":          map[string]any{"type": "string"},
					},
				},
			},
		},
		"security": []map[string]any{{"bearerAuth": []string{}}},
		"paths": map[string]any{
			"/healthz":                                      op("GET", "System", "Liveness probe", false),
			"/readyz":                                       op("GET", "System", "Readiness probe (DB ping)", false),
			"/api/v1/meta":                                  op("GET", "System", "Server metadata and capabilities", false),
			"/api/v1/openapi.json":                          op("GET", "System", "OpenAPI 3.1 contract", false),
			"/api/v1/heartbeat/{token}":                     multiOp([]string{"GET", "POST"}, "Heartbeat", "Passive monitor push check-in", false),
			"/api/v1/auth/login":                            op("POST", "Auth", "Authenticate internal user (web/ios/api)", false),
			"/api/v1/auth/refresh":                          op("POST", "Auth", "Refresh access token using refresh token or cookie", false),
			"/api/v1/auth/logout":                           op("POST", "Auth", "Revoke current session", true),
			"/api/v1/auth/me":                               multiOp([]string{"GET", "PUT"}, "Auth", "Read or update current user profile", true),
			"/api/v1/auth/password":                         op("PUT", "Auth", "Change current user password", true),
			"/api/v1/auth/sessions":                         op("GET", "Auth", "List active sessions / devices", true),
			"/api/v1/auth/sessions/{id}":                    op("DELETE", "Auth", "Revoke a specific session / device", true),
			"/api/v1/auth/api-keys":                         multiOp([]string{"GET", "POST"}, "Auth", "List or create personal API keys", true),
			"/api/v1/auth/api-keys/{id}":                    op("DELETE", "Auth", "Revoke a personal API key", true),
			"/api/v1/probes/catalog":                        op("GET", "Catalog", "List all 23 protocol probes, JSON schemas, and runtime availability", true),
			"/api/v1/clash/protocols":                       op("GET", "Clash", "List supported Clash/Mihomo encrypted proxy protocols and defaults", true),
			"/api/v1/clash/test-ad-hoc":                     op("POST", "Clash", "Test a raw proxy mapping or URI without saving", true),
			"/api/v1/clash/subscriptions":                   multiOp([]string{"GET", "POST"}, "Clash", "List or import Clash YAML/Base64/URL subscriptions", true),
			"/api/v1/clash/subscriptions/{id}":              multiOp([]string{"GET", "PATCH", "DELETE"}, "Clash", "Get, update, or delete subscription", true),
			"/api/v1/clash/subscriptions/{id}/sync":         op("POST", "Clash", "Re-fetch or re-parse subscription nodes preserving history", true),
			"/api/v1/clash/subscriptions/{id}/test":         op("POST", "Clash", "Batch availability, latency, exit IP, and speed test with SSE progress", true),
			"/api/v1/clash/nodes":                           op("GET", "Clash", "List parsed proxy nodes (secrets redacted)", true),
			"/api/v1/clash/nodes/{id}":                      multiOp([]string{"GET", "DELETE"}, "Clash", "Get or delete parsed proxy node", true),
			"/api/v1/clash/nodes/{id}/test":                 op("POST", "Clash", "Test single proxy node latency, availability, exit IP, and download speed", true),
			"/api/v1/clash/nodes/{id}/promote":              op("POST", "Clash", "Promote a Clash proxy node into a continuous clash_proxy monitor", true),
			"/api/v1/bark/catalog":                          op("GET", "Catalog", "List Bark sounds, levels, AES algorithms, and template variables", true),
			"/api/v1/dashboard/summary":                     op("GET", "Dashboard", "Compact status snapshot for WebUI and iPhone widgets", true),
			"/api/v1/events/stream":                         op("GET", "Realtime", "ACL-filtered SSE event stream (supports ?since_id= and Last-Event-ID)", true),
			"/api/v1/mobile/bootstrap":                      op("GET", "Mobile", "Single-roundtrip iPhone startup payload (reserved/active)", true),
			"/api/v1/devices":                               op("GET", "Mobile", "List registered iPhone APNs devices", true),
			"/api/v1/devices/register":                      op("POST", "Mobile", "Register future direct APNs device token", true),
			"/api/v1/devices/{id}":                          op("DELETE", "Mobile", "Delete registered device token", true),
			"/api/v1/groups":                                multiOp([]string{"GET", "POST"}, "Groups", "List or create resource groups", true),
			"/api/v1/groups/{id}":                           multiOp([]string{"GET", "PATCH", "DELETE"}, "Groups", "Get, update, or delete group", true),
			"/api/v1/nodes":                                 multiOp([]string{"GET", "POST"}, "Nodes", "List or create servers/nodes", true),
			"/api/v1/nodes/{id}":                            multiOp([]string{"GET", "PATCH", "DELETE"}, "Nodes", "Get, update, or delete node", true),
			"/api/v1/nodes/{id}/monitors":                   op("GET", "Nodes", "List authorized monitors on node", true),
			"/api/v1/nodes/{id}/pause":                      op("POST", "Nodes", "Pause all monitors on node", true),
			"/api/v1/nodes/{id}/resume":                     op("POST", "Nodes", "Resume all monitors on node", true),
			"/api/v1/monitors":                              multiOp([]string{"GET", "POST"}, "Monitors", "List or create protocol monitors", true),
			"/api/v1/monitors/{id}":                         multiOp([]string{"GET", "PATCH", "DELETE"}, "Monitors", "Get, update (preserving masked secrets), or delete monitor", true),
			"/api/v1/monitors/{id}/pause":                   op("POST", "Monitors", "Pause monitor", true),
			"/api/v1/monitors/{id}/resume":                  op("POST", "Monitors", "Resume monitor", true),
			"/api/v1/monitors/{id}/check-now":               op("POST", "Monitors", "Trigger immediate probe execution", true),
			"/api/v1/monitors/{id}/checks":                  op("GET", "Monitors", "List raw probe check results", true),
			"/api/v1/monitors/{id}/metrics":                 op("GET", "Monitors", "Query 1h/6h/24h/7d/30d/90d uptime and latency series", true),
			"/api/v1/monitors/{id}/rotate-heartbeat-token":  op("POST", "Monitors", "Rotate passive heartbeat push token", true),
			"/api/v1/incidents":                             op("GET", "Incidents", "List incidents scoped by ACL", true),
			"/api/v1/incidents/{id}":                        op("GET", "Incidents", "Get incident detail", true),
			"/api/v1/incidents/{id}/ack":                    op("POST", "Incidents", "Acknowledge incident", true),
			"/api/v1/incidents/{id}/resolve":                op("POST", "Incidents", "Resolve incident manually", true),
			"/api/v1/incidents/{id}/notifications":          op("GET", "Incidents", "List notifications linked to incident", true),
			"/api/v1/maintenance":                           multiOp([]string{"GET", "POST"}, "Maintenance", "List or create one-time/cron maintenance windows", true),
			"/api/v1/maintenance/{id}":                      multiOp([]string{"GET", "PATCH", "DELETE"}, "Maintenance", "Get, update, or delete maintenance window", true),
			"/api/v1/bark-channels":                         multiOp([]string{"GET", "POST"}, "Bark", "List or create Bark channels (AES E2E encrypted optional)", true),
			"/api/v1/bark-channels/{id}":                    multiOp([]string{"GET", "PATCH", "DELETE"}, "Bark", "Get, update, or delete Bark channel", true),
			"/api/v1/bark-channels/{id}/test":               op("POST", "Bark", "Send test Bark notification with full parameter overrides", true),
			"/api/v1/bark-channels/{id}/recall":             op("POST", "Bark", "Recall a sent Bark notification via id + delete=1", true),
			"/api/v1/alert-rules":                           multiOp([]string{"GET", "POST"}, "Alerts", "List or create alert rules", true),
			"/api/v1/alert-rules/preview":                   op("POST", "Alerts", "Render alert template against sample monitor data", true),
			"/api/v1/alert-rules/{id}":                      multiOp([]string{"GET", "PATCH", "DELETE"}, "Alerts", "Get, update, or delete alert rule", true),
			"/api/v1/notifications":                         op("GET", "Alerts", "List notification delivery logs", true),
			"/api/v1/notifications/{id}/retry":              op("POST", "Alerts", "Re-queue notification for immediate retry", true),
			"/api/v1/grants":                                multiOp([]string{"GET", "POST"}, "Authorization", "List or create resource grants (admin or delegated grants.manage)", true),
			"/api/v1/grants/{id}":                           op("DELETE", "Authorization", "Revoke resource grant", true),
			"/api/v1/admin/users":                           multiOp([]string{"GET", "POST"}, "Admin", "List or create internal user accounts", true),
			"/api/v1/admin/users/{id}":                      multiOp([]string{"GET", "PATCH", "DELETE"}, "Admin", "Manage internal user account", true),
			"/api/v1/admin/users/{id}/permissions":          op("PUT", "Admin", "Update user role and granular permissions", true),
			"/api/v1/admin/users/{id}/effective-access":     op("GET", "Admin", "Inspect computed effective access across groups/nodes/monitors", true),
			"/api/v1/admin/users/{id}/reset-password":       op("POST", "Admin", "Reset user password and optionally revoke sessions", true),
			"/api/v1/admin/users/{id}/revoke-sessions":      op("POST", "Admin", "Revoke all active sessions for user", true),
			"/api/v1/admin/grants":                          multiOp([]string{"GET", "POST"}, "Admin", "Alias for /api/v1/grants", true),
			"/api/v1/admin/grants/{id}":                     op("DELETE", "Admin", "Alias for /api/v1/grants/{id}", true),
			"/api/v1/admin/resources/transfer-ownership":    op("POST", "Admin", "Transfer ownership of resources between internal users", true),
			"/api/v1/admin/settings":                        multiOp([]string{"GET", "PUT"}, "Admin", "Read or update system settings", true),
			"/api/v1/admin/audit-logs":                      op("GET", "Admin", "Query security and authorization audit logs", true),
			"/api/v1/admin/system-status":                   op("GET", "Admin", "Runtime metrics, DB stats, ICMP capability, scheduler depth", true),
			"/api/v1/admin/backup":                          op("POST", "Admin", "Trigger safe SQLite VACUUM INTO hot backup", true),
		},
	}
}

func (s *Server) handleOpenAPI(w http.ResponseWriter, _ *http.Request) {
	WriteJSON(w, http.StatusOK, s.OpenAPISpec())
}

func op(method, tag, summary string, secured bool) map[string]any {
	return multiOp([]string{method}, tag, summary, secured)
}

func multiOp(methods []string, tag, summary string, secured bool) map[string]any {
	m := make(map[string]any, len(methods))
	for _, method := range methods {
		key := string(method[0]+32) + method[1:]
		switch method {
		case "GET":
			key = "get"
		case "POST":
			key = "post"
		case "PUT":
			key = "put"
		case "PATCH":
			key = "patch"
		case "DELETE":
			key = "delete"
		}
		entry := map[string]any{
			"tags":    []string{tag},
			"summary": summary,
			"responses": map[string]any{
				"200": map[string]any{"description": "OK"},
				"400": map[string]any{"description": "Bad Request (RFC 9457 Problem)"},
				"401": map[string]any{"description": "Unauthorized"},
				"403": map[string]any{"description": "Forbidden"},
			},
		}
		if !secured {
			entry["security"] = []map[string]any{}
		}
		m[key] = entry
	}
	return m
}
