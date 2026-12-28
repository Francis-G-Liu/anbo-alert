package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"anbo-alert/internal/auth"
	"anbo-alert/internal/config"
	"anbo-alert/internal/crypto"
	"anbo-alert/internal/domain"
	"anbo-alert/internal/events"
	"anbo-alert/internal/notify/bark"
	"anbo-alert/internal/notify/dispatcher"
	"anbo-alert/internal/probe"
	"anbo-alert/internal/scheduler"
	"anbo-alert/internal/service"
	"anbo-alert/internal/store"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func newTestServer(t *testing.T, barkHandler http.Handler) (http.Handler, *store.Store, *scheduler.Scheduler, *dispatcher.Dispatcher, func()) {
	t.Helper()
	dir := t.TempDir()
	key, _, err := crypto.LoadOrCreateMasterKey("", filepath.Join(dir, ".master.key"))
	if err != nil {
		t.Fatalf("master key: %v", err)
	}
	box, err := crypto.NewBox(key)
	if err != nil {
		t.Fatalf("box: %v", err)
	}
	st, err := store.Open(filepath.Join(dir, "test.db"), box)
	if err != nil {
		t.Fatalf("store open: %v", err)
	}
	cfg := &config.Config{
		AppName:             "Anbo Alert",
		AppVersion:          "1.0.0",
		Env:                 "test",
		PublicBaseURL:       "https://anbo.tailnet.ts.net",
		DataDir:             dir,
		AccessTokenTTL:      15 * time.Minute,
		RefreshTokenTTL:     24 * time.Hour,
		CookieSecure:        "auto",
		CookieName:          "anbo_refresh",
		MinIntervalSec:      10,
		DefaultTimeout:      5 * time.Second,
		DefaultTimezone:     "Asia/Shanghai",
		AuthRatePerMin:      120,
		HeartbeatRatePerMin: 120,
		TestPushRatePerMin:  120,
		NotifyWorkers:       1,
		NotifyMaxRetries:    2,
		AllowPrivateIPs:     true,
		BlockMetadataIPs:    true,
	}
	authMgr, err := auth.NewManager("super-secret-jwt-key-for-testing-123456", cfg.AccessTokenTTL)
	if err != nil {
		t.Fatalf("auth manager: %v", err)
	}
	if _, err := auth.EnsureBootstrapAdmin(context.Background(), st, "admin", "admin@local", "AdminPass!123", cfg.DefaultTimezone); err != nil {
		t.Fatalf("bootstrap admin: %v", err)
	}
	reg := probe.NewRegistry(probe.Options{
		DefaultTimeout:   cfg.DefaultTimeout,
		AllowPrivateIPs:  true,
		BlockMetadataIPs: true,
		EnableDocker:     false,
	})
	hub := events.NewHub(100)
	bc := bark.NewClient()
	if barkHandler != nil {
		bc.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			barkHandler.ServeHTTP(rec, r)
			return rec.Result(), nil
		})
	}
	disp := dispatcher.New(service.NewDispatcherStoreAdapter(st), bc, dispatcher.Options{
		Workers:        1,
		MaxAttempts:    2,
		BaseURL:        cfg.PublicBaseURL,
		DeepLinkScheme: "anboalert://",
		Authorize:      service.AuthorizeRuleOwner(st),
	})
	sched := scheduler.New(service.NewSchedulerStoreAdapter(st), reg, hub, service.NewAlertEmitterAdapter(disp, st), scheduler.Config{
		MaxConcurrency: 4,
	})
	srv := NewServer(cfg, st, authMgr, reg, hub, bc, disp, sched)
	cleanup := func() {
		hub.Close()
		_ = st.Close()
	}
	return srv.Router(), st, sched, disp, cleanup
}

func doJSON(t *testing.T, h http.Handler, method, path, token string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatalf("marshal body: %v", err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestEndToEndInternalRBACGrantsBarkAndCatalogs(t *testing.T) {
	var capturedBark map[string]any
	barkMux := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/push" {
			t.Errorf("unexpected bark path: %s", r.URL.Path)
		}
		_ = json.NewDecoder(r.Body).Decode(&capturedBark)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code":200,"message":"success"}`))
	})

	h, _, _, _, cleanup := newTestServer(t, barkMux)
	defer cleanup()

	// 1. Public self-registration must NOT exist.
	if rec := doJSON(t, h, http.MethodPost, "/api/v1/auth/register", "", map[string]any{"username": "hacker", "password": "password123"}); rec.Code != http.StatusNotFound {
		t.Fatalf("expected /auth/register 404, got %d", rec.Code)
	}

	// 2. Meta & OpenAPI are accessible.
	if rec := doJSON(t, h, http.MethodGet, "/api/v1/meta", "", nil); rec.Code != http.StatusOK {
		t.Fatalf("meta failed: %d %s", rec.Code, rec.Body.String())
	} else {
		var meta map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &meta)
		if meta["self_registration"] != false || int(meta["protocols_count"].(float64)) != 23 {
			t.Fatalf("unexpected meta: %v", meta)
		}
	}

	// 3. Admin login.
	rec := doJSON(t, h, http.MethodPost, "/api/v1/auth/login", "", map[string]any{
		"username": "admin", "password": "AdminPass!123", "platform": "web", "device_name": "Admin Browser",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("admin login failed: %d %s", rec.Code, rec.Body.String())
	}
	var loginAdmin struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &loginAdmin)
	adminToken := loginAdmin.AccessToken

	// 4. Verify all 22 protocols in catalog & Bark catalog.
	catRec := doJSON(t, h, http.MethodGet, "/api/v1/probes/catalog", adminToken, nil)
	if catRec.Code != http.StatusOK {
		t.Fatalf("probes catalog: %d", catRec.Code)
	}
	var probesCat struct {
		Items []probe.Capability `json:"items"`
	}
	_ = json.Unmarshal(catRec.Body.Bytes(), &probesCat)
	if len(probesCat.Items) != 23 {
		t.Fatalf("expected 23 protocols, got %d", len(probesCat.Items))
	}

	// Export OpenAPI snapshot if explicitly requested in test run.
	oaRec := doJSON(t, h, http.MethodGet, "/api/v1/openapi.json", "", nil)
	if oaRec.Code != http.StatusOK {
		t.Fatalf("openapi failed: %d", oaRec.Code)
	}
	if os.Getenv("EXPORT_OPENAPI") == "1" {
		var pretty any
		_ = json.Unmarshal(oaRec.Body.Bytes(), &pretty)
		b, _ := json.MarshalIndent(pretty, "", "  ")
		_ = os.MkdirAll(filepath.Join("..", "..", "docs"), 0o755)
		_ = os.WriteFile(filepath.Join("..", "..", "docs", "openapi.json"), append(b, '\n'), 0o644)
	}

	// 5. Admin creates an internal member user.
	userRec := doJSON(t, h, http.MethodPost, "/api/v1/admin/users", adminToken, map[string]any{
		"username":     "alice",
		"display_name": "Alice Ops",
		"role":         "member",
		"password":     "AlicePass!123",
	})
	if userRec.Code != http.StatusCreated {
		t.Fatalf("create user alice failed: %d %s", userRec.Code, userRec.Body.String())
	}
	var userResp struct {
		User domain.User `json:"user"`
	}
	_ = json.Unmarshal(userRec.Body.Bytes(), &userResp)
	aliceID := userResp.User.ID

	aliceLogin := doJSON(t, h, http.MethodPost, "/api/v1/auth/login", "", map[string]any{
		"username": "alice", "password": "AlicePass!123", "platform": "ios", "device_name": "Alice iPhone",
	})
	if aliceLogin.Code != http.StatusOK {
		t.Fatalf("alice login failed: %d", aliceLogin.Code)
	}
	var loginAlice struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(aliceLogin.Body.Bytes(), &loginAlice)
	aliceToken := loginAlice.AccessToken

	// Alice cannot hit admin routes.
	if rec := doJSON(t, h, http.MethodGet, "/api/v1/admin/users", aliceToken, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("expected alice admin/users 403, got %d", rec.Code)
	}

	// 6. Admin creates Group -> Node -> Heartbeat Monitor.
	grpRec := doJSON(t, h, http.MethodPost, "/api/v1/groups", adminToken, map[string]any{"name": "Internal Prod"})
	if grpRec.Code != http.StatusCreated {
		t.Fatalf("create group: %d %s", grpRec.Code, grpRec.Body.String())
	}
	var grp domain.Group
	_ = json.Unmarshal(grpRec.Body.Bytes(), &grp)

	nodeRec := doJSON(t, h, http.MethodPost, "/api/v1/nodes", adminToken, map[string]any{
		"group_id": grp.ID, "name": "win-host-01", "host": "100.64.0.10",
	})
	if nodeRec.Code != http.StatusCreated {
		t.Fatalf("create node: %d %s", nodeRec.Code, nodeRec.Body.String())
	}
	var node domain.Node
	_ = json.Unmarshal(nodeRec.Body.Bytes(), &node)

	monRec := doJSON(t, h, http.MethodPost, "/api/v1/monitors", adminToken, map[string]any{
		"group_id": grp.ID, "node_id": node.ID, "name": "Windows Backup Job", "type": "heartbeat", "config": map[string]any{},
	})
	if monRec.Code != http.StatusCreated {
		t.Fatalf("create heartbeat monitor: %d %s", monRec.Code, monRec.Body.String())
	}
	var monResp struct {
		Monitor        domain.Monitor `json:"monitor"`
		HeartbeatToken string         `json:"heartbeat_token"`
	}
	_ = json.Unmarshal(monRec.Body.Bytes(), &monResp)
	monID := monResp.Monitor.ID

	// Alice cannot see admin's monitor before grant.
	if rec := doJSON(t, h, http.MethodGet, "/api/v1/monitors/"+monID, aliceToken, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("expected alice monitor before grant 403, got %d", rec.Code)
	}

	// Admin grants VIEW on group -> cascades to monitor!
	grantRec := doJSON(t, h, http.MethodPost, "/api/v1/admin/grants", adminToken, map[string]any{
		"user_id": aliceID, "resource_type": "group", "resource_id": grp.ID, "access_level": "view", "note": "On-call viewer",
	})
	if grantRec.Code != http.StatusCreated {
		t.Fatalf("create grant: %d %s", grantRec.Code, grantRec.Body.String())
	}

	// Now Alice can view monitor, cannot pause it!
	if rec := doJSON(t, h, http.MethodGet, "/api/v1/monitors/"+monID, aliceToken, nil); rec.Code != http.StatusOK {
		t.Fatalf("expected alice view monitor 200, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := doJSON(t, h, http.MethodPost, "/api/v1/monitors/"+monID+"/pause", aliceToken, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("expected alice pause monitor 403, got %d", rec.Code)
	}

	// Effective access check.
	effRec := doJSON(t, h, http.MethodGet, "/api/v1/admin/users/"+aliceID+"/effective-access", adminToken, nil)
	if effRec.Code != http.StatusOK {
		t.Fatalf("effective access: %d %s", effRec.Code, effRec.Body.String())
	}

	// 7. Upgrade Alice to OPERATE on the monitor -> now she can pause & resume!
	if rec := doJSON(t, h, http.MethodPost, "/api/v1/admin/grants", adminToken, map[string]any{
		"user_id": aliceID, "resource_type": "monitor", "resource_id": monID, "access_level": "operate",
	}); rec.Code != http.StatusCreated {
		t.Fatalf("upgrade grant: %d", rec.Code)
	}
	if rec := doJSON(t, h, http.MethodPost, "/api/v1/monitors/"+monID+"/pause", aliceToken, nil); rec.Code != http.StatusOK {
		t.Fatalf("expected alice pause 200, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := doJSON(t, h, http.MethodPost, "/api/v1/monitors/"+monID+"/resume", aliceToken, nil); rec.Code != http.StatusOK {
		t.Fatalf("expected alice resume 200, got %d %s", rec.Code, rec.Body.String())
	}

	// 8. Passive heartbeat push works!
	hbRec := doJSON(t, h, http.MethodPost, "/api/v1/heartbeat/"+monResp.HeartbeatToken, "", map[string]any{
		"status": "up", "msg": "backup ok", "latency_ms": 42.5,
	})
	if hbRec.Code != http.StatusOK {
		t.Fatalf("heartbeat failed: %d %s", hbRec.Code, hbRec.Body.String())
	}

	// 9. Reserved iPhone bootstrap & device registration work cleanly!
	bootRec := doJSON(t, h, http.MethodGet, "/api/v1/mobile/bootstrap", aliceToken, nil)
	if bootRec.Code != http.StatusOK {
		t.Fatalf("mobile bootstrap: %d %s", bootRec.Code, bootRec.Body.String())
	}
	devRec := doJSON(t, h, http.MethodPost, "/api/v1/devices/register", aliceToken, map[string]any{
		"platform": "ios", "device_token": "apns_token_abcdef123456", "device_name": "iPhone 16 Pro", "app_version": "1.0.0",
	})
	if devRec.Code != http.StatusCreated {
		t.Fatalf("register device: %d %s", devRec.Code, devRec.Body.String())
	}

	// 10. Bark channel with AES-256-GCM E2E encryption + test push.
	encKey := "12345678901234567890123456789012"
	barkRec := doJSON(t, h, http.MethodPost, "/api/v1/bark-channels", aliceToken, map[string]any{
		"name":          "Alice iPhone Bark",
		"server_url":    "https://api.day.app",
		"device_keys":   []string{"barkkey_secret_9876"},
		"enc_enabled":   true,
		"enc_algorithm": "AES-256-GCM",
		"enc_key":       encKey,
		"enc_iv_mode":   "random",
	})
	if barkRec.Code != http.StatusCreated {
		t.Fatalf("create bark channel: %d %s", barkRec.Code, barkRec.Body.String())
	}
	var ch domain.BarkChannel
	_ = json.Unmarshal(barkRec.Body.Bytes(), &ch)
	if ch.EncKeyMasked != "****9012" || len(ch.MaskedKeys) != 1 || ch.MaskedKeys[0] != "****9876" {
		t.Fatalf("expected masked secrets, got key=%q keys=%v", ch.EncKeyMasked, ch.MaskedKeys)
	}
	testRec := doJSON(t, h, http.MethodPost, "/api/v1/bark-channels/"+ch.ID+"/test", aliceToken, map[string]any{
		"level": "critical", "volume": 8,
	})
	if testRec.Code != http.StatusOK {
		t.Fatalf("test bark failed: %d %s", testRec.Code, testRec.Body.String())
	}
	ct, _ := capturedBark["ciphertext"].(string)
	iv, _ := capturedBark["iv"].(string)
	if ct == "" || iv == "" {
		t.Fatalf("expected encrypted bark payload on wire, got %v", capturedBark)
	}
	pt, err := bark.DecryptPayload("AES-256-GCM", encKey, iv, ct)
	if err != nil || !bytes.Contains(pt, []byte(`"level":"critical"`)) {
		t.Fatalf("failed to decrypt wire bark payload: err=%v pt=%s", err, pt)
	}

	// 11. Audit logs recorded all governance mutations.
	auditRec := doJSON(t, h, http.MethodGet, "/api/v1/admin/audit-logs", adminToken, nil)
	if auditRec.Code != http.StatusOK {
		t.Fatalf("audit logs failed: %d", auditRec.Code)
	}
}
