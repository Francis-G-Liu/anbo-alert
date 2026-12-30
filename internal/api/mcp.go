package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/go-chi/chi/v5"
)

const defaultMCPProtocolVersion = "2025-03-26"

type jsonRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type jsonRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *jsonRPCError   `json:"error,omitempty"`
}

type jsonRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type mcpToolDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

type mcpToolCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
}

type mcpContentBlock struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type mcpToolCallResult struct {
	Content []mcpContentBlock `json:"content"`
	IsError bool              `json:"isError,omitempty"`
}

// memResponseWriter captures an in-process HTTP handler response without importing httptest.
type memResponseWriter struct {
	header http.Header
	code   int
	body   bytes.Buffer
}

func newMemResponseWriter() *memResponseWriter {
	return &memResponseWriter{
		header: make(http.Header),
		code:   http.StatusOK,
	}
}

func (m *memResponseWriter) Header() http.Header         { return m.header }
func (m *memResponseWriter) WriteHeader(statusCode int)  { m.code = statusCode }
func (m *memResponseWriter) Write(p []byte) (int, error) { return m.body.Write(p) }

func (s *Server) registerMCPRoutes(r chi.Router) {
	r.Group(func(r chi.Router) {
		r.Use(s.authenticate)
		r.Post("/", s.handleMCPPost)
		r.Get("/", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Allow", "POST, DELETE, OPTIONS")
			http.Error(w, "Method Not Allowed: use POST for stateless MCP Streamable HTTP", http.StatusMethodNotAllowed)
		})
		r.Delete("/", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		})
	})
}

func (s *Server) handleMCPPost(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4<<20)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		writeJSONRPCError(w, nil, -32700, "failed to read request body: "+err.Error())
		return
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		writeJSONRPCError(w, nil, -32700, "empty request body")
		return
	}

	// Support JSON-RPC batch requests
	if trimmed[0] == '[' {
		var batch []jsonRPCRequest
		if err := json.Unmarshal(trimmed, &batch); err != nil {
			writeJSONRPCError(w, nil, -32700, "invalid JSON-RPC batch: "+err.Error())
			return
		}
		responses := make([]jsonRPCResponse, 0, len(batch))
		for _, req := range batch {
			if resp, ok := s.processMCPRequest(r, req); ok {
				responses = append(responses, resp)
			}
		}
		if len(responses) == 0 {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		WriteJSON(w, http.StatusOK, responses)
		return
	}

	var req jsonRPCRequest
	if err := json.Unmarshal(trimmed, &req); err != nil {
		writeJSONRPCError(w, nil, -32700, "invalid JSON-RPC request: "+err.Error())
		return
	}
	resp, hasResp := s.processMCPRequest(r, req)
	if !hasResp {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	WriteJSON(w, http.StatusOK, resp)
}

func writeJSONRPCError(w http.ResponseWriter, id json.RawMessage, code int, msg string) {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	WriteJSON(w, http.StatusOK, jsonRPCResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error:   &jsonRPCError{Code: code, Message: msg},
	})
}

func (s *Server) processMCPRequest(r *http.Request, req jsonRPCRequest) (jsonRPCResponse, bool) {
	// Notifications have no ID; acknowledge silently with 202 Accepted.
	isNotification := len(bytes.TrimSpace(req.ID)) == 0 || string(bytes.TrimSpace(req.ID)) == "null"
	if req.JSONRPC != "" && req.JSONRPC != "2.0" {
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &jsonRPCError{Code: -32600, Message: "jsonrpc must be '2.0'"},
		}, true
	}

	switch req.Method {
	case "initialize":
		var params struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &params)
		ver := defaultMCPProtocolVersion
		switch params.ProtocolVersion {
		case "2024-11-05", "2025-03-26", "2025-06-18":
			ver = params.ProtocolVersion
		}
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": ver,
				"capabilities": map[string]any{
					"tools": map[string]any{"listChanged": false},
				},
				"serverInfo": map[string]any{
					"name":    "anbo-alert",
					"version": s.cfg.AppVersion,
				},
				"instructions": "Control Anbo Alert monitors, groups, nodes, incidents, maintenance windows, Bark notification channels/rules (including custom sound names), and Clash/Mihomo proxy subscriptions. All calls run under the authenticated user's API key / RBAC permissions.",
			},
		}, true

	case "notifications/initialized", "notifications/cancelled":
		return jsonRPCResponse{}, false

	case "ping":
		if isNotification {
			return jsonRPCResponse{}, false
		}
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{},
		}, true

	case "tools/list":
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"tools": mcpToolsCatalog(),
			},
		}, true

	case "tools/call":
		var params mcpToolCallParams
		if err := json.Unmarshal(req.Params, &params); err != nil || strings.TrimSpace(params.Name) == "" {
			return jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &jsonRPCError{Code: -32602, Message: "invalid tools/call params"},
			}, true
		}
		result := s.execMCPTool(r, params.Name, params.Arguments)
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  result,
		}, true

	default:
		if isNotification {
			return jsonRPCResponse{}, false
		}
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &jsonRPCError{Code: -32601, Message: fmt.Sprintf("method not found: %s", req.Method)},
		}, true
	}
}

func (s *Server) invokeAPI(parent *http.Request, method, path string, body any) mcpToolCallResult {
	var bodyReader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return mcpErr("failed to encode request payload: " + err.Error())
		}
		bodyReader = bytes.NewReader(b)
	}
	// Use a fresh chi RouteContext so the inner dispatch doesn't inherit the outer /mcp match state.
	ctx := context.WithValue(parent.Context(), chi.RouteCtxKey, chi.NewRouteContext())
	req, err := http.NewRequestWithContext(ctx, method, path, bodyReader)
	if err != nil {
		return mcpErr("failed to build internal request: " + err.Error())
	}
	if authz := parent.Header.Get("Authorization"); authz != "" {
		req.Header.Set("Authorization", authz)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.RemoteAddr = parent.RemoteAddr
	if ua := parent.Header.Get("User-Agent"); ua != "" {
		req.Header.Set("User-Agent", ua)
	}

	rec := newMemResponseWriter()
	s.apiRouter.ServeHTTP(rec, req)

	text := strings.TrimSpace(rec.body.String())
	if text == "" {
		text = fmt.Sprintf(`{"status":%d}`, rec.code)
	} else {
		var pretty bytes.Buffer
		if err := json.Indent(&pretty, rec.body.Bytes(), "", "  "); err == nil {
			text = pretty.String()
		}
	}
	return mcpToolCallResult{
		Content: []mcpContentBlock{{Type: "text", Text: text}},
		IsError: rec.code >= 400,
	}
}

func mcpErr(msg string) mcpToolCallResult {
	return mcpToolCallResult{
		Content: []mcpContentBlock{{Type: "text", Text: msg}},
		IsError: true,
	}
}

func parseArgsMap(raw json.RawMessage) (map[string]any, error) {
	out := map[string]any{}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return out, nil
	}
	if err := json.Unmarshal(trimmed, &out); err != nil {
		return nil, fmt.Errorf("invalid arguments JSON: %w", err)
	}
	return out, nil
}

func argString(m map[string]any, key string) string {
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	s, ok := v.(string)
	if ok {
		return strings.TrimSpace(s)
	}
	return fmt.Sprintf("%v", v)
}

func requireArgString(m map[string]any, key string) (string, error) {
	s := argString(m, key)
	if s == "" {
		return "", fmt.Errorf("missing required argument: %s", key)
	}
	return s, nil
}

func appendQuery(base string, kv ...string) string {
	q := url.Values{}
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i+1] != "" {
			q.Set(kv[i], kv[i+1])
		}
	}
	if enc := q.Encode(); enc != "" {
		return base + "?" + enc
	}
	return base
}

func withoutKeys(m map[string]any, drop ...string) map[string]any {
	skip := make(map[string]struct{}, len(drop))
	for _, k := range drop {
		skip[k] = struct{}{}
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		if _, bad := skip[k]; !bad {
			out[k] = v
		}
	}
	return out
}

func (s *Server) execMCPTool(r *http.Request, name string, rawArgs json.RawMessage) mcpToolCallResult {
	args, err := parseArgsMap(rawArgs)
	if err != nil {
		return mcpErr(err.Error())
	}

	switch name {
	// Overview & Catalogs
	case "anbo_get_meta":
		return s.invokeAPI(r, http.MethodGet, "/api/v1/meta", nil)
	case "anbo_get_overview":
		return s.invokeAPI(r, http.MethodGet, "/api/v1/dashboard/summary", nil)
	case "anbo_list_probes_catalog":
		return s.invokeAPI(r, http.MethodGet, "/api/v1/probes/catalog", nil)
	case "anbo_get_bark_catalog":
		return s.invokeAPI(r, http.MethodGet, "/api/v1/bark/catalog", nil)

	// Groups
	case "anbo_list_groups":
		return s.invokeAPI(r, http.MethodGet, "/api/v1/groups", nil)
	case "anbo_create_group":
		return s.invokeAPI(r, http.MethodPost, "/api/v1/groups", args)
	case "anbo_update_group":
		id, err := requireArgString(args, "id")
		if err != nil {
			return mcpErr(err.Error())
		}
		return s.invokeAPI(r, http.MethodPatch, "/api/v1/groups/"+url.PathEscape(id), withoutKeys(args, "id"))
	case "anbo_delete_group":
		id, err := requireArgString(args, "id")
		if err != nil {
			return mcpErr(err.Error())
		}
		return s.invokeAPI(r, http.MethodDelete, "/api/v1/groups/"+url.PathEscape(id), nil)

	// Nodes
	case "anbo_list_nodes":
		return s.invokeAPI(r, http.MethodGet, "/api/v1/nodes", nil)
	case "anbo_create_node":
		return s.invokeAPI(r, http.MethodPost, "/api/v1/nodes", args)
	case "anbo_update_node":
		id, err := requireArgString(args, "id")
		if err != nil {
			return mcpErr(err.Error())
		}
		return s.invokeAPI(r, http.MethodPatch, "/api/v1/nodes/"+url.PathEscape(id), withoutKeys(args, "id"))
	case "anbo_delete_node":
		id, err := requireArgString(args, "id")
		if err != nil {
			return mcpErr(err.Error())
		}
		return s.invokeAPI(r, http.MethodDelete, "/api/v1/nodes/"+url.PathEscape(id), nil)

	// Monitors
	case "anbo_list_monitors":
		path := appendQuery("/api/v1/monitors",
			"group_id", argString(args, "group_id"),
			"node_id", argString(args, "node_id"),
			"status", argString(args, "status"),
			"type", argString(args, "type"),
		)
		return s.invokeAPI(r, http.MethodGet, path, nil)
	case "anbo_get_monitor":
		id, err := requireArgString(args, "id")
		if err != nil {
			return mcpErr(err.Error())
		}
		return s.invokeAPI(r, http.MethodGet, "/api/v1/monitors/"+url.PathEscape(id), nil)
	case "anbo_create_monitor":
		return s.invokeAPI(r, http.MethodPost, "/api/v1/monitors", args)
	case "anbo_update_monitor":
		id, err := requireArgString(args, "id")
		if err != nil {
			return mcpErr(err.Error())
		}
		return s.invokeAPI(r, http.MethodPatch, "/api/v1/monitors/"+url.PathEscape(id), withoutKeys(args, "id"))
	case "anbo_delete_monitor":
		id, err := requireArgString(args, "id")
		if err != nil {
			return mcpErr(err.Error())
		}
		return s.invokeAPI(r, http.MethodDelete, "/api/v1/monitors/"+url.PathEscape(id), nil)
	case "anbo_pause_monitor":
		id, err := requireArgString(args, "id")
		if err != nil {
			return mcpErr(err.Error())
		}
		return s.invokeAPI(r, http.MethodPost, "/api/v1/monitors/"+url.PathEscape(id)+"/pause", nil)
	case "anbo_resume_monitor":
		id, err := requireArgString(args, "id")
		if err != nil {
			return mcpErr(err.Error())
		}
		return s.invokeAPI(r, http.MethodPost, "/api/v1/monitors/"+url.PathEscape(id)+"/resume", nil)
	case "anbo_check_monitor_now":
		id, err := requireArgString(args, "id")
		if err != nil {
			return mcpErr(err.Error())
		}
		return s.invokeAPI(r, http.MethodPost, "/api/v1/monitors/"+url.PathEscape(id)+"/check-now", nil)
	case "anbo_get_monitor_checks":
		id, err := requireArgString(args, "id")
		if err != nil {
			return mcpErr(err.Error())
		}
		path := appendQuery("/api/v1/monitors/"+url.PathEscape(id)+"/checks", "limit", argString(args, "limit"))
		return s.invokeAPI(r, http.MethodGet, path, nil)
	case "anbo_get_monitor_metrics":
		id, err := requireArgString(args, "id")
		if err != nil {
			return mcpErr(err.Error())
		}
		path := appendQuery("/api/v1/monitors/"+url.PathEscape(id)+"/metrics", "range", argString(args, "range"))
		return s.invokeAPI(r, http.MethodGet, path, nil)

	// Incidents & Maintenance
	case "anbo_list_incidents":
		path := appendQuery("/api/v1/incidents",
			"status", argString(args, "status"),
			"limit", argString(args, "limit"),
		)
		return s.invokeAPI(r, http.MethodGet, path, nil)
	case "anbo_ack_incident":
		id, err := requireArgString(args, "id")
		if err != nil {
			return mcpErr(err.Error())
		}
		return s.invokeAPI(r, http.MethodPost, "/api/v1/incidents/"+url.PathEscape(id)+"/ack", withoutKeys(args, "id"))
	case "anbo_resolve_incident":
		id, err := requireArgString(args, "id")
		if err != nil {
			return mcpErr(err.Error())
		}
		return s.invokeAPI(r, http.MethodPost, "/api/v1/incidents/"+url.PathEscape(id)+"/resolve", withoutKeys(args, "id"))
	case "anbo_list_maintenance":
		return s.invokeAPI(r, http.MethodGet, "/api/v1/maintenance", nil)
	case "anbo_create_maintenance":
		return s.invokeAPI(r, http.MethodPost, "/api/v1/maintenance", args)
	case "anbo_delete_maintenance":
		id, err := requireArgString(args, "id")
		if err != nil {
			return mcpErr(err.Error())
		}
		return s.invokeAPI(r, http.MethodDelete, "/api/v1/maintenance/"+url.PathEscape(id), nil)

	// Bark Channels, Alert Rules & Logs
	case "anbo_list_bark_channels":
		path := appendQuery("/api/v1/bark-channels", "all", argString(args, "all"))
		return s.invokeAPI(r, http.MethodGet, path, nil)
	case "anbo_create_bark_channel":
		return s.invokeAPI(r, http.MethodPost, "/api/v1/bark-channels", args)
	case "anbo_update_bark_channel":
		id, err := requireArgString(args, "id")
		if err != nil {
			return mcpErr(err.Error())
		}
		return s.invokeAPI(r, http.MethodPatch, "/api/v1/bark-channels/"+url.PathEscape(id), withoutKeys(args, "id"))
	case "anbo_delete_bark_channel":
		id, err := requireArgString(args, "id")
		if err != nil {
			return mcpErr(err.Error())
		}
		return s.invokeAPI(r, http.MethodDelete, "/api/v1/bark-channels/"+url.PathEscape(id), nil)
	case "anbo_test_bark_channel":
		id, err := requireArgString(args, "id")
		if err != nil {
			return mcpErr(err.Error())
		}
		return s.invokeAPI(r, http.MethodPost, "/api/v1/bark-channels/"+url.PathEscape(id)+"/test", withoutKeys(args, "id"))
	case "anbo_list_alert_rules":
		return s.invokeAPI(r, http.MethodGet, "/api/v1/alert-rules", nil)
	case "anbo_create_alert_rule":
		return s.invokeAPI(r, http.MethodPost, "/api/v1/alert-rules", args)
	case "anbo_update_alert_rule":
		id, err := requireArgString(args, "id")
		if err != nil {
			return mcpErr(err.Error())
		}
		return s.invokeAPI(r, http.MethodPatch, "/api/v1/alert-rules/"+url.PathEscape(id), withoutKeys(args, "id"))
	case "anbo_delete_alert_rule":
		id, err := requireArgString(args, "id")
		if err != nil {
			return mcpErr(err.Error())
		}
		return s.invokeAPI(r, http.MethodDelete, "/api/v1/alert-rules/"+url.PathEscape(id), nil)
	case "anbo_list_notifications":
		path := appendQuery("/api/v1/notifications", "limit", argString(args, "limit"))
		return s.invokeAPI(r, http.MethodGet, path, nil)

	// Clash / Mihomo
	case "anbo_list_clash_subscriptions":
		return s.invokeAPI(r, http.MethodGet, "/api/v1/clash/subscriptions", nil)
	case "anbo_import_clash_subscription":
		return s.invokeAPI(r, http.MethodPost, "/api/v1/clash/subscriptions", args)
	case "anbo_sync_clash_subscription":
		id, err := requireArgString(args, "id")
		if err != nil {
			return mcpErr(err.Error())
		}
		return s.invokeAPI(r, http.MethodPost, "/api/v1/clash/subscriptions/"+url.PathEscape(id)+"/sync", withoutKeys(args, "id"))
	case "anbo_list_clash_nodes":
		path := appendQuery("/api/v1/clash/nodes", "subscription_id", argString(args, "subscription_id"))
		return s.invokeAPI(r, http.MethodGet, path, nil)
	case "anbo_test_clash_node":
		id, err := requireArgString(args, "id")
		if err != nil {
			return mcpErr(err.Error())
		}
		return s.invokeAPI(r, http.MethodPost, "/api/v1/clash/nodes/"+url.PathEscape(id)+"/test", withoutKeys(args, "id"))
	case "anbo_promote_clash_node":
		id, err := requireArgString(args, "id")
		if err != nil {
			return mcpErr(err.Error())
		}
		return s.invokeAPI(r, http.MethodPost, "/api/v1/clash/nodes/"+url.PathEscape(id)+"/promote", withoutKeys(args, "id"))

	// Admin (RBAC-gated by underlying routes)
	case "anbo_list_users":
		return s.invokeAPI(r, http.MethodGet, "/api/v1/admin/users", nil)
	case "anbo_list_audit_logs":
		path := appendQuery("/api/v1/admin/audit-logs", "limit", argString(args, "limit"))
		return s.invokeAPI(r, http.MethodGet, path, nil)
	case "anbo_get_system_status":
		return s.invokeAPI(r, http.MethodGet, "/api/v1/admin/system-status", nil)

	default:
		return mcpErr(fmt.Sprintf("unknown tool: %s", name))
	}
}

func objSchema(props map[string]any, required ...string) map[string]any {
	s := map[string]any{
		"type":       "object",
		"properties": props,
	}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

func strProp(desc string) map[string]any  { return map[string]any{"type": "string", "description": desc} }
func intProp(desc string) map[string]any  { return map[string]any{"type": "integer", "description": desc} }
func boolProp(desc string) map[string]any { return map[string]any{"type": "boolean", "description": desc} }

func mcpToolsCatalog() []mcpToolDef {
	empty := objSchema(map[string]any{})
	idOnly := objSchema(map[string]any{"id": strProp("Resource ID")}, "id")

	return []mcpToolDef{
		// Overview & Catalogs
		{Name: "anbo_get_meta", Description: "Get server version, protocol count, and ICMP/Docker capabilities.", InputSchema: empty},
		{Name: "anbo_get_overview", Description: "Get dashboard summary counts, uptime, open incidents, and recent checks.", InputSchema: empty},
		{Name: "anbo_list_probes_catalog", Description: "List all 23 supported monitor protocols and their JSON config schemas.", InputSchema: empty},
		{Name: "anbo_get_bark_catalog", Description: "List built-in Bark sounds, levels, AES encryption modes, and alert template variables.", InputSchema: empty},

		// Groups
		{Name: "anbo_list_groups", Description: "List accessible monitor groups.", InputSchema: empty},
		{Name: "anbo_create_group", Description: "Create a monitor group.", InputSchema: objSchema(map[string]any{
			"name":        strProp("Group name"),
			"color":       strProp("Hex color, e.g. #10b981"),
			"description": strProp("Optional description"),
			"shared":      boolProp("Admin only: share read-only with all users"),
		}, "name")},
		{Name: "anbo_update_group", Description: "Update a monitor group by ID.", InputSchema: objSchema(map[string]any{
			"id":          strProp("Group ID"),
			"name":        strProp("New group name"),
			"color":       strProp("Hex color"),
			"description": strProp("Description"),
		}, "id")},
		{Name: "anbo_delete_group", Description: "Delete a monitor group by ID.", InputSchema: idOnly},

		// Nodes
		{Name: "anbo_list_nodes", Description: "List accessible server/host nodes and derived statuses.", InputSchema: empty},
		{Name: "anbo_create_node", Description: "Create a server/host node.", InputSchema: objSchema(map[string]any{
			"name":        strProp("Node name"),
			"host":        strProp("Hostname or IP address"),
			"region":      strProp("Optional region label"),
			"group_id":    strProp("Optional group ID"),
			"description": strProp("Optional description"),
			"shared":      boolProp("Admin only: share read-only with all users"),
		}, "name")},
		{Name: "anbo_update_node", Description: "Update a server/host node by ID.", InputSchema: objSchema(map[string]any{
			"id":          strProp("Node ID"),
			"name":        strProp("Node name"),
			"host":        strProp("Hostname or IP address"),
			"region":      strProp("Region label"),
			"group_id":    strProp("Group ID"),
			"description": strProp("Description"),
		}, "id")},
		{Name: "anbo_delete_node", Description: "Delete a node by ID.", InputSchema: idOnly},

		// Monitors
		{Name: "anbo_list_monitors", Description: "List accessible monitors with optional filtering by group_id, node_id, status, or type.", InputSchema: objSchema(map[string]any{
			"group_id": strProp("Filter by group ID"),
			"node_id":  strProp("Filter by node ID"),
			"status":   strProp("Filter by status: up, degraded, down, maintenance, paused, pending"),
			"type":     strProp("Filter by protocol type (e.g. http, icmp, tcp, dns, clash_proxy)"),
		})},
		{Name: "anbo_get_monitor", Description: "Get full details for a single monitor.", InputSchema: idOnly},
		{Name: "anbo_create_monitor", Description: "Create a new monitor (supports all 23 protocols; check anbo_list_probes_catalog for config schema).", InputSchema: objSchema(map[string]any{
			"name":               strProp("Monitor name"),
			"type":               strProp("Protocol type, e.g. http, tls, tcp, udp, icmp, dns, clash_proxy, heartbeat"),
			"config":             map[string]any{"type": "object", "description": "Protocol-specific config object (e.g. {\"url\":\"https://example.com\"} for http)"},
			"node_id":            strProp("Optional node ID"),
			"group_id":           strProp("Optional group ID"),
			"interval_sec":       intProp("Probe interval in seconds (default 60)"),
			"timeout_ms":         intProp("Timeout in milliseconds (default 10000)"),
			"max_retries":        intProp("Consecutive failures before alerting (default 3)"),
			"recovery_threshold": intProp("Consecutive successes before recovery (default 2)"),
			"enabled":            boolProp("Enable immediately (default true)"),
			"description":        strProp("Optional description"),
		}, "name", "type", "config")},
		{Name: "anbo_update_monitor", Description: "Update an existing monitor by ID.", InputSchema: objSchema(map[string]any{
			"id":           strProp("Monitor ID"),
			"name":         strProp("New name"),
			"config":       map[string]any{"type": "object", "description": "Partial or full config update"},
			"node_id":      strProp("Node ID"),
			"group_id":     strProp("Group ID"),
			"interval_sec": intProp("Probe interval in seconds"),
			"timeout_ms":   intProp("Timeout in milliseconds"),
			"max_retries":  intProp("Failure threshold"),
			"enabled":      boolProp("Enabled flag"),
			"description":  strProp("Description"),
		}, "id")},
		{Name: "anbo_delete_monitor", Description: "Permanently delete a monitor and its check history.", InputSchema: idOnly},
		{Name: "anbo_pause_monitor", Description: "Pause a monitor.", InputSchema: idOnly},
		{Name: "anbo_resume_monitor", Description: "Resume a paused monitor.", InputSchema: idOnly},
		{Name: "anbo_check_monitor_now", Description: "Trigger an immediate active probe on a monitor and return the result.", InputSchema: idOnly},
		{Name: "anbo_get_monitor_checks", Description: "Fetch recent check results for a monitor.", InputSchema: objSchema(map[string]any{
			"id":    strProp("Monitor ID"),
			"limit": intProp("Max records (default 30)"),
		}, "id")},
		{Name: "anbo_get_monitor_metrics", Description: "Fetch rolled-up latency/availability metrics for a monitor.", InputSchema: objSchema(map[string]any{
			"id":    strProp("Monitor ID"),
			"range": strProp("Window: 1h, 6h, 24h, 7d, 30d, 90d"),
		}, "id")},

		// Incidents & Maintenance
		{Name: "anbo_list_incidents", Description: "List incidents (open, acked, or resolved).", InputSchema: objSchema(map[string]any{
			"status": strProp("Filter by status: open, acked, resolved"),
			"limit":  intProp("Max records"),
		})},
		{Name: "anbo_ack_incident", Description: "Acknowledge an open incident.", InputSchema: objSchema(map[string]any{
			"id":   strProp("Incident ID"),
			"note": strProp("Optional acknowledgement note"),
		}, "id")},
		{Name: "anbo_resolve_incident", Description: "Manually resolve an incident.", InputSchema: objSchema(map[string]any{
			"id":   strProp("Incident ID"),
			"note": strProp("Optional resolution note"),
		}, "id")},
		{Name: "anbo_list_maintenance", Description: "List maintenance windows.", InputSchema: empty},
		{Name: "anbo_create_maintenance", Description: "Create a maintenance window to silence alerts.", InputSchema: objSchema(map[string]any{
			"name":       strProp("Window name"),
			"scope_type": strProp("global, group, node, or monitor"),
			"scope_id":   strProp("Target resource ID when scope_type is not global"),
			"start_at":   strProp("RFC3339 start time"),
			"end_at":     strProp("RFC3339 end time"),
			"cron_expr":  strProp("Optional recurring cron expression"),
			"timezone":   strProp("Timezone, e.g. Asia/Shanghai"),
		}, "name")},
		{Name: "anbo_delete_maintenance", Description: "Delete a maintenance window.", InputSchema: idOnly},

		// Bark Channels, Alert Rules & Logs
		{Name: "anbo_list_bark_channels", Description: "List Bark notification channels (secrets redacted).", InputSchema: objSchema(map[string]any{
			"all": boolProp("Admin only: list all users' channels"),
		})},
		{Name: "anbo_create_bark_channel", Description: "Create a Bark push channel. defaults.sound accepts any built-in sound or custom Bark ringtone name.", InputSchema: objSchema(map[string]any{
			"name":           strProp("Channel display name"),
			"server_url":     strProp("Bark server URL, e.g. https://api.day.app or self-hosted URL"),
			"device_keys":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Bark device keys"},
			"is_self_hosted": boolProp("True for self-hosted bark-server"),
			"defaults":       map[string]any{"type": "object", "description": "Default Bark options (level, sound, volume, group, icon, recall_on_recovery, etc.)"},
		}, "name", "server_url", "device_keys")},
		{Name: "anbo_update_bark_channel", Description: "Update a Bark channel or its defaults (including custom sound name).", InputSchema: objSchema(map[string]any{
			"id":          strProp("Bark channel ID"),
			"name":        strProp("Channel name"),
			"server_url":  strProp("Bark server URL"),
			"device_keys": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"defaults":    map[string]any{"type": "object"},
			"enabled":     boolProp("Enabled flag"),
		}, "id")},
		{Name: "anbo_delete_bark_channel", Description: "Delete a Bark channel.", InputSchema: idOnly},
		{Name: "anbo_test_bark_channel", Description: "Send a real test push notification via a Bark channel (optional override fields like sound, level, volume).", InputSchema: objSchema(map[string]any{
			"id":     strProp("Bark channel ID"),
			"sound":  strProp("Optional sound override (built-in or custom name)"),
			"level":  strProp("Optional level: passive, active, timeSensitive, critical"),
			"volume": intProp("Optional volume 0-10"),
		}, "id")},
		{Name: "anbo_list_alert_rules", Description: "List alert routing rules.", InputSchema: empty},
		{Name: "anbo_create_alert_rule", Description: "Create an alert routing rule connecting events to Bark channels.", InputSchema: objSchema(map[string]any{
			"name":        strProp("Rule name"),
			"scope_type":  strProp("global, group, node, or monitor"),
			"scope_id":    strProp("Target ID if scope_type != global"),
			"events":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Events: DOWN, DEGRADED, TLS_EXPIRING, RECOVERED, ESCALATED, REPEAT, HEARTBEAT_MISSED"},
			"channel_ids": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Target Bark channel IDs"},
			"enabled":     boolProp("Enabled flag (default true)"),
		}, "name", "scope_type", "events", "channel_ids")},
		{Name: "anbo_update_alert_rule", Description: "Update an alert routing rule.", InputSchema: objSchema(map[string]any{
			"id":          strProp("Alert rule ID"),
			"name":        strProp("Rule name"),
			"events":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"channel_ids": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"enabled":     boolProp("Enabled flag"),
		}, "id")},
		{Name: "anbo_delete_alert_rule", Description: "Delete an alert routing rule.", InputSchema: idOnly},
		{Name: "anbo_list_notifications", Description: "List Bark delivery logs.", InputSchema: objSchema(map[string]any{
			"limit": intProp("Max log entries"),
		})},

		// Clash / Mihomo
		{Name: "anbo_list_clash_subscriptions", Description: "List imported Clash/Mihomo proxy subscriptions.", InputSchema: empty},
		{Name: "anbo_import_clash_subscription", Description: "Import a Clash/Mihomo proxy subscription by URL or raw YAML/URI list.", InputSchema: objSchema(map[string]any{
			"name":        strProp("Subscription name"),
			"source_type": strProp("url, yaml, or uri_list"),
			"url":         strProp("Subscription URL (when source_type=url)"),
			"content":     strProp("Raw YAML or Base64/URI list (when source_type=yaml or uri_list)"),
		}, "name", "source_type")},
		{Name: "anbo_sync_clash_subscription", Description: "Sync/refresh a Clash subscription.", InputSchema: idOnly},
		{Name: "anbo_list_clash_nodes", Description: "List Clash/Mihomo proxy nodes.", InputSchema: objSchema(map[string]any{
			"subscription_id": strProp("Optional subscription ID filter"),
		})},
		{Name: "anbo_test_clash_node", Description: "Test availability, latency, exit IP, or download speed of a Clash proxy node.", InputSchema: objSchema(map[string]any{
			"id":            strProp("Clash node ID"),
			"check_speed":   boolProp("Run streaming download speed test"),
			"check_exit_ip": boolProp("Query exit IP through the proxy"),
		}, "id")},
		{Name: "anbo_promote_clash_node", Description: "Promote a Clash proxy node into a continuous clash_proxy monitor.", InputSchema: objSchema(map[string]any{
			"id":           strProp("Clash node ID"),
			"name":         strProp("Optional monitor name"),
			"interval_sec": intProp("Optional probe interval in seconds"),
		}, "id")},

		// Admin (RBAC-gated)
		{Name: "anbo_list_users", Description: "List users (requires users.read / admin).", InputSchema: empty},
		{Name: "anbo_list_audit_logs", Description: "List audit logs (requires audit.read / admin).", InputSchema: objSchema(map[string]any{
			"limit": intProp("Max records"),
		})},
		{Name: "anbo_get_system_status", Description: "Get server health, database size, and scheduler status (admin only).", InputSchema: empty},
	}
}
