package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"anbo-alert/internal/domain"
)

func startMockHTTPProxy(t *testing.T) (host string, port int, targetURL string, closeFn func()) {
	t.Helper()
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/204":
			w.WriteHeader(http.StatusNoContent)
		case "/ip":
			_, _ = w.Write([]byte("203.0.113.77\n"))
		case "/speed":
			w.WriteHeader(http.StatusOK)
			chunk := bytes.Repeat([]byte("A"), 32*1024)
			for i := 0; i < 8; i++ {
				_, _ = w.Write(chunk)
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			up, err := net.Dial("tcp", r.Host)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			hj, ok := w.(http.Hijacker)
			if !ok {
				_ = up.Close()
				return
			}
			clientConn, _, err := hj.Hijack()
			if err != nil {
				_ = up.Close()
				return
			}
			_, _ = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
			go func() {
				defer up.Close()
				defer clientConn.Close()
				buf := make([]byte, 32*1024)
				for {
					n, err := clientConn.Read(buf)
					if n > 0 {
						_, _ = up.Write(buf[:n])
					}
					if err != nil {
						return
					}
				}
			}()
			go func() {
				defer up.Close()
				defer clientConn.Close()
				buf := make([]byte, 32*1024)
				for {
					n, err := up.Read(buf)
					if n > 0 {
						_, _ = clientConn.Write(buf[:n])
					}
					if err != nil {
						return
					}
				}
			}()
			return
		}
		// Forward HTTP proxy request directly to local targetSrv
		req, err := http.NewRequestWithContext(r.Context(), r.Method, targetSrv.URL+r.URL.RequestURI(), nil)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		w.WriteHeader(resp.StatusCode)
		buf := make([]byte, 32*1024)
		for {
			n, err := resp.Body.Read(buf)
			if n > 0 {
				_, _ = w.Write(buf[:n])
			}
			if err != nil {
				break
			}
		}
	}))
	h, pStr, _ := net.SplitHostPort(proxySrv.Listener.Addr().String())
	p, _ := strconv.Atoi(pStr)
	return h, p, targetSrv.URL, func() {
		proxySrv.Close()
		targetSrv.Close()
	}
}

func TestClashSubscriptionImportTestAndPromoteAPI(t *testing.T) {
	h, _, _, _, cleanup := newTestServer(t, nil)
	defer cleanup()

	proxyHost, proxyPort, targetURL, stopProxy := startMockHTTPProxy(t)
	defer stopProxy()

	// Admin login
	rec := doJSON(t, h, http.MethodPost, "/api/v1/auth/login", "", map[string]any{
		"username": "admin", "password": "AdminPass!123", "platform": "web",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("admin login: %d %s", rec.Code, rec.Body.String())
	}
	var loginAdmin struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &loginAdmin)
	adminToken := loginAdmin.AccessToken

	// Create member WITHOUT clash.manage permission -> must be forbidden.
	uRec := doJSON(t, h, http.MethodPost, "/api/v1/admin/users", adminToken, map[string]any{
		"username": "bob", "role": "member", "password": "BobPassword!123",
	})
	if uRec.Code != http.StatusCreated {
		t.Fatalf("create bob: %d %s", uRec.Code, uRec.Body.String())
	}
	bLogin := doJSON(t, h, http.MethodPost, "/api/v1/auth/login", "", map[string]any{
		"username": "bob", "password": "BobPassword!123", "platform": "web",
	})
	var loginBob struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(bLogin.Body.Bytes(), &loginBob)
	if rec := doJSON(t, h, http.MethodGet, "/api/v1/clash/protocols", loginBob.AccessToken, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("expected bob /clash/protocols 403, got %d", rec.Code)
	}

	// Protocols endpoint lists modern Clash encrypted protocols.
	pRec := doJSON(t, h, http.MethodGet, "/api/v1/clash/protocols", adminToken, nil)
	if pRec.Code != http.StatusOK || !bytes.Contains(pRec.Body.Bytes(), []byte(`"vless"`)) || !bytes.Contains(pRec.Body.Bytes(), []byte(`"hysteria2"`)) {
		t.Fatalf("unexpected protocols response: %d %s", pRec.Code, pRec.Body.String())
	}

	// Import Clash YAML subscription with one real local HTTP proxy and one VLESS secret node.
	yamlContent := fmt.Sprintf(`
proxies:
  - name: Local-HTTP-Proxy
    type: http
    server: %s
    port: %d
    password: super-secret-proxy-pass
  - name: Tokyo-VLESS-REALITY
    type: vless
    server: example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    network: tcp
    flow: xtls-rprx-vision
`, proxyHost, proxyPort)
	subRec := doJSON(t, h, http.MethodPost, "/api/v1/clash/subscriptions", adminToken, map[string]any{
		"name":        "My Test Sub",
		"source_type": "yaml",
		"content":     yamlContent,
	})
	if subRec.Code != http.StatusCreated {
		t.Fatalf("create clash sub failed: %d %s", subRec.Code, subRec.Body.String())
	}
	var subResp struct {
		Subscription domain.ClashSubscription `json:"subscription"`
		Added        int                      `json:"added"`
	}
	_ = json.Unmarshal(subRec.Body.Bytes(), &subResp)
	if subResp.Added != 2 || subResp.Subscription.NodeCount != 2 {
		t.Fatalf("expected 2 imported nodes, got %+v", subResp)
	}

	// List nodes -> verify secrets are redacted!
	nodesRec := doJSON(t, h, http.MethodGet, "/api/v1/clash/nodes?subscription_id="+subResp.Subscription.ID, adminToken, nil)
	if nodesRec.Code != http.StatusOK {
		t.Fatalf("list clash nodes: %d %s", nodesRec.Code, nodesRec.Body.String())
	}
	if bytes.Contains(nodesRec.Body.Bytes(), []byte("11111111-2222-3333-4444-555555555555")) || bytes.Contains(nodesRec.Body.Bytes(), []byte("super-secret-proxy-pass")) {
		t.Fatalf("secret leaked in clash nodes response: %s", nodesRec.Body.String())
	}
	var nodesResp struct {
		Items []domain.ClashNode `json:"items"`
	}
	_ = json.Unmarshal(nodesRec.Body.Bytes(), &nodesResp)
	var httpNodeID string
	for _, n := range nodesResp.Items {
		if n.Name == "Local-HTTP-Proxy" {
			httpNodeID = n.ID
		}
	}
	if httpNodeID == "" {
		t.Fatalf("Local-HTTP-Proxy node missing")
	}

	// Test single node latency + exit IP + download speed via local mock HTTP proxy.
	// Note: using test-ad-hoc without password since mock proxy has no auth, or HTTP test via local target URL.
	testRec := doJSON(t, h, http.MethodPost, "/api/v1/clash/test-ad-hoc", adminToken, map[string]any{
		"proxy": map[string]any{
			"name":   "MockProxy",
			"type":   "http",
			"server": proxyHost,
			"port":   proxyPort,
		},
		"test_url":        targetURL + "/204",
		"expected_status": "204",
		"check_exit_ip":   true,
		"exit_ip_url":     targetURL + "/ip",
		"check_speed":     true,
		"speed_test_url":  targetURL + "/speed",
	})
	if testRec.Code != http.StatusOK {
		t.Fatalf("ad-hoc clash test failed: %d %s", testRec.Code, testRec.Body.String())
	}
	var testRes domain.ClashNodeTestResult
	_ = json.Unmarshal(testRec.Body.Bytes(), &testRes)
	if !testRes.Available || testRes.StatusCode != 204 || testRes.ExitIP != "203.0.113.77" || testRes.SpeedBytes <= 0 || testRes.SpeedMbps <= 0 {
		t.Fatalf("unexpected ad-hoc test result: %+v", testRes)
	}

	// Promote parsed node into continuous clash_proxy monitor.
	promRec := doJSON(t, h, http.MethodPost, "/api/v1/clash/nodes/"+httpNodeID+"/promote", adminToken, map[string]any{
		"name":           "Promoted Proxy Monitor",
		"interval_sec":   60,
		"max_latency_ms": 500,
		"check_speed":    false,
	})
	if promRec.Code != http.StatusCreated {
		t.Fatalf("promote failed: %d %s", promRec.Code, promRec.Body.String())
	}
	var mon domain.Monitor
	_ = json.Unmarshal(promRec.Body.Bytes(), &mon)
	if mon.Type != domain.TypeClashProxy {
		t.Fatalf("expected clash_proxy monitor type, got %s", mon.Type)
	}
	if bytes.Contains(promRec.Body.Bytes(), []byte("super-secret-proxy-pass")) {
		t.Fatalf("proxy password leaked in promoted monitor response: %s", promRec.Body.String())
	}
}
