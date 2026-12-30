package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"anbo-alert/internal/domain"
)

func TestMCPEndpointEndToEnd(t *testing.T) {
	var capturedBark map[string]any
	barkMock := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&capturedBark)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code":200,"message":"success"}`))
	})

	h, _, _, _, cleanup := newTestServer(t, barkMock)
	defer cleanup()

	// Login as bootstrap admin
	loginRec := doJSON(t, h, http.MethodPost, "/api/v1/auth/login", "", map[string]any{
		"username": "admin",
		"password": "AdminPass!123",
	})
	if loginRec.Code != http.StatusOK {
		t.Fatalf("admin login failed: %d %s", loginRec.Code, loginRec.Body.String())
	}
	var loginResp struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(loginRec.Body.Bytes(), &loginResp); err != nil || loginResp.AccessToken == "" {
		t.Fatalf("bad login response: %s", loginRec.Body.String())
	}

	// Create an API key (anbo_...) for MCP access
	keyRec := doJSON(t, h, http.MethodPost, "/api/v1/auth/api-keys", loginResp.AccessToken, map[string]any{"name": "mcp-test"})
	if keyRec.Code != http.StatusCreated {
		t.Fatalf("create api key failed: %d %s", keyRec.Code, keyRec.Body.String())
	}
	var keyResp struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(keyRec.Body.Bytes(), &keyResp); err != nil || !strings.HasPrefix(keyResp.Token, "anbo_") {
		t.Fatalf("unexpected api key response: %s", keyRec.Body.String())
	}

	// 1. Unauthenticated /mcp must return 401
	unauth := doJSON(t, h, http.MethodPost, "/mcp", "", map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize"})
	if unauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated /mcp, got %d", unauth.Code)
	}

	// 2. GET /mcp returns 405
	getReq := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	getReq.Header.Set("Authorization", "Bearer "+keyResp.Token)
	getRec := httptest.NewRecorder()
	h.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on GET /mcp, got %d", getRec.Code)
	}

	// 3. initialize via API key
	initRec := doJSON(t, h, http.MethodPost, "/mcp", keyResp.Token, map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "initialize",
		"params":  map[string]any{"protocolVersion": "2025-03-26"},
	})
	if initRec.Code != http.StatusOK {
		t.Fatalf("initialize failed: %d %s", initRec.Code, initRec.Body.String())
	}
	var initResp jsonRPCResponse
	if err := json.Unmarshal(initRec.Body.Bytes(), &initResp); err != nil || initResp.Error != nil {
		t.Fatalf("bad initialize response: %s", initRec.Body.String())
	}

	// 4. notifications/initialized returns 202
	notifRec := doJSON(t, h, http.MethodPost, "/mcp", keyResp.Token, map[string]any{
		"jsonrpc": "2.0",
		"method":  "notifications/initialized",
	})
	if notifRec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for notification, got %d %s", notifRec.Code, notifRec.Body.String())
	}

	// 5. tools/list works on /api/v1/mcp alias too
	listRec := doJSON(t, h, http.MethodPost, "/api/v1/mcp", keyResp.Token, map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "tools/list",
	})
	if listRec.Code != http.StatusOK || !strings.Contains(listRec.Body.String(), "anbo_create_monitor") {
		t.Fatalf("tools/list unexpected: %d %s", listRec.Code, listRec.Body.String())
	}

	// 6. Create monitor via MCP
	createRec := doJSON(t, h, http.MethodPost, "/mcp", keyResp.Token, map[string]any{
		"jsonrpc": "2.0",
		"id":      3,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "anbo_create_monitor",
			"arguments": map[string]any{
				"name":   "MCP HTTP Check",
				"type":   "http",
				"config": map[string]any{"url": "https://example.com/health"},
			},
		},
	})
	var createRPC struct {
		Result mcpToolCallResult `json:"result"`
	}
	if err := json.Unmarshal(createRec.Body.Bytes(), &createRPC); err != nil || createRPC.Result.IsError {
		t.Fatalf("anbo_create_monitor failed: %s", createRec.Body.String())
	}
	var mon domain.Monitor
	if err := json.Unmarshal([]byte(createRPC.Result.Content[0].Text), &mon); err != nil || mon.ID == "" {
		t.Fatalf("unexpected monitor payload: %s", createRPC.Result.Content[0].Text)
	}

	// 7. Invalid monitor config via MCP returns isError=true with real 400 detail
	badRec := doJSON(t, h, http.MethodPost, "/mcp", keyResp.Token, map[string]any{
		"jsonrpc": "2.0",
		"id":      4,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "anbo_create_monitor",
			"arguments": map[string]any{
				"name":   "Bad URL",
				"type":   "http",
				"config": map[string]any{"url": "example.com"},
			},
		},
	})
	var badRPC struct {
		Result mcpToolCallResult `json:"result"`
	}
	if err := json.Unmarshal(badRec.Body.Bytes(), &badRPC); err != nil || !badRPC.Result.IsError || !strings.Contains(badRPC.Result.Content[0].Text, "url scheme must be http or https") {
		t.Fatalf("expected 400 validation detail via MCP, got: %s", badRec.Body.String())
	}

	// 8. Create Bark channel with custom sound + test push via MCP
	barkRec := doJSON(t, h, http.MethodPost, "/mcp", keyResp.Token, map[string]any{
		"jsonrpc": "2.0",
		"id":      5,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "anbo_create_bark_channel",
			"arguments": map[string]any{
				"name":        "Custom Sound Test",
				"server_url":  "https://api.day.app",
				"device_keys": []string{"testkey123456"},
				"defaults":    map[string]any{"sound": "my_custom_ringtone.caf", "level": "active"},
			},
		},
	})
	var barkRPC struct {
		Result mcpToolCallResult `json:"result"`
	}
	if err := json.Unmarshal(barkRec.Body.Bytes(), &barkRPC); err != nil || barkRPC.Result.IsError || !strings.Contains(barkRPC.Result.Content[0].Text, "my_custom_ringtone.caf") {
		t.Fatalf("custom Bark sound via MCP failed: %s", barkRec.Body.String())
	}
	var ch domain.BarkChannel
	if err := json.Unmarshal([]byte(barkRPC.Result.Content[0].Text), &ch); err != nil || ch.ID == "" {
		t.Fatalf("bad bark channel json: %s", barkRPC.Result.Content[0].Text)
	}

	testPushRec := doJSON(t, h, http.MethodPost, "/mcp", keyResp.Token, map[string]any{
		"jsonrpc": "2.0",
		"id":      6,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "anbo_test_bark_channel",
			"arguments": map[string]any{"id": ch.ID},
		},
	})
	var pushRPC struct {
		Result mcpToolCallResult `json:"result"`
	}
	if err := json.Unmarshal(testPushRec.Body.Bytes(), &pushRPC); err != nil || pushRPC.Result.IsError {
		t.Fatalf("anbo_test_bark_channel failed: %s", testPushRec.Body.String())
	}
	if got, _ := capturedBark["sound"].(string); got != "my_custom_ringtone.caf" {
		t.Fatalf("expected outgoing Bark payload sound=my_custom_ringtone.caf, got %q (body=%v)", got, capturedBark)
	}

	// 9. Verify delete monitor via MCP
	delRec := doJSON(t, h, http.MethodPost, "/mcp", keyResp.Token, map[string]any{
		"jsonrpc": "2.0",
		"id":      7,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "anbo_delete_monitor",
			"arguments": map[string]any{"id": mon.ID},
		},
	})
	var delRPC struct {
		Result mcpToolCallResult `json:"result"`
	}
	if err := json.Unmarshal(delRec.Body.Bytes(), &delRPC); err != nil || delRPC.Result.IsError {
		t.Fatalf("anbo_delete_monitor failed: %s", delRec.Body.String())
	}

	// 10. Verify RBAC: member cannot call anbo_list_users via MCP
	memCreate := doJSON(t, h, http.MethodPost, "/api/v1/admin/users", loginResp.AccessToken, map[string]any{
		"username":             "mcp_member",
		"password":             "MemberPass!123",
		"role":                 "member",
		"must_change_password": false,
	})
	if memCreate.Code != http.StatusCreated {
		t.Fatalf("create member failed: %d %s", memCreate.Code, memCreate.Body.String())
	}
	memLogin := doJSON(t, h, http.MethodPost, "/api/v1/auth/login", "", map[string]any{
		"username": "mcp_member",
		"password": "MemberPass!123",
	})
	var memResp struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(memLogin.Body.Bytes(), &memResp)

	rbacRec := doJSON(t, h, http.MethodPost, "/mcp", memResp.AccessToken, map[string]any{
		"jsonrpc": "2.0",
		"id":      8,
		"method":  "tools/call",
		"params":  map[string]any{"name": "anbo_list_users"},
	})
	var rbacRPC struct {
		Result mcpToolCallResult `json:"result"`
	}
	if err := json.Unmarshal(rbacRec.Body.Bytes(), &rbacRPC); err != nil || !rbacRPC.Result.IsError || !strings.Contains(rbacRPC.Result.Content[0].Text, "403") {
		t.Fatalf("expected 403 RBAC rejection via MCP, got: %s", rbacRec.Body.String())
	}
}
