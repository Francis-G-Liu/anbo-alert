package clash

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"anbo-alert/internal/domain"
)

func TestParseContentClashYAML(t *testing.T) {
	yamlData := []byte(`
proxies:
  - name: "HK Node"
    type: vless
    server: hk.example.com
    port: "443"
    udp: true
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    reality-opts:
      public-key: pubkey123456
      short-id: abcd1234
    ws-opts:
      path: /ws
      headers:
        Host: cdn.example.com
        Authorization: Bearer secret-token
  - name: "HK Node"
    type: hy2
    server: hk2.example.com
    port: 8443
    password: hy2-password-9999
`)
	sourceType, proxies, err := ParseContent(yamlData)
	if err != nil {
		t.Fatalf("ParseContent failed: %v", err)
	}
	if sourceType != "yaml" {
		t.Fatalf("expected sourceType yaml, got %q", sourceType)
	}
	if len(proxies) != 2 {
		t.Fatalf("expected 2 proxies, got %d", len(proxies))
	}
	p0, p1 := proxies[0], proxies[1]
	if p0.Name != "HK Node" || p0.Protocol != "vless" || p0.Server != "hk.example.com" || p0.Port != 443 || !p0.UDP {
		t.Fatalf("unexpected first proxy: %+v", p0)
	}
	if p1.Name != "HK Node-01" || p1.Protocol != "hysteria2" || p1.Server != "hk2.example.com" || p1.Port != 8443 {
		t.Fatalf("unexpected second proxy: %+v", p1)
	}
	if p0.StableKey == "" || p1.StableKey == "" || p0.StableKey == p1.StableKey {
		t.Fatalf("expected distinct non-empty stable keys: %q vs %q", p0.StableKey, p1.StableKey)
	}
	if !json.Valid(p0.RawJSON) || !json.Valid(p1.RawJSON) {
		t.Fatalf("expected valid RawJSON")
	}

	// Verify deterministic StableKey on repeat parse.
	_, again, err := ParseContent(yamlData)
	if err != nil {
		t.Fatalf("second ParseContent failed: %v", err)
	}
	if again[0].StableKey != p0.StableKey || again[1].StableKey != p1.StableKey {
		t.Fatalf("stable keys not deterministic across parses")
	}
}

func TestParseContentBase64AndURIs(t *testing.T) {
	vmessJSON := `{"v":"2","ps":"VMess-1","add":"vmess.example.com","port":"443","id":"11111111-2222-3333-4444-555555555555","aid":"0","scy":"auto","net":"ws","host":"vm.example.com","path":"/v","tls":"tls"}`
	vmessURI := "vmess://" + base64.StdEncoding.EncodeToString([]byte(vmessJSON))
	ssUser := base64.RawURLEncoding.EncodeToString([]byte("aes-128-gcm:sspass1234"))
	ssURI := "ss://" + ssUser + "@ss.example.com:8388#SS-1"
	ssrInner := fmt.Sprintf("ssr.example.com:8389:origin:aes-256-cfb:plain:%s/?remarks=%s",
		base64.RawURLEncoding.EncodeToString([]byte("ssrpass")),
		base64.RawURLEncoding.EncodeToString([]byte("SSR-1")),
	)
	ssrURI := "ssr://" + base64.RawURLEncoding.EncodeToString([]byte(ssrInner))
	vlessURI := "vless://11111111-2222-3333-4444-555555555555@vless.example.com:443?security=reality&sni=example.com&pbk=pub123&sid=01ab#VLESS-1"
	trojanURI := "trojan://trojanpass@trojan.example.com:443?sni=tj.example.com#Trojan-1"
	hy2URI := "hysteria2://hy2pass@hy2.example.com:443?sni=hy2.example.com#HY2-1"
	hy2ShortURI := "hy2://hy2pass2@hy2b.example.com:8443?insecure=1#HY2-Short"
	tuicURI := "tuic://11111111-2222-3333-4444-555555555555:tuicpass@tuic.example.com:443?sni=tuic.example.com#TUIC-1"
	anytlsURI := "anytls://anypass@any.example.com:443?sni=any.example.com#AnyTLS-1"
	socksURI := "socks5://user:pass@socks.example.com:1080#SOCKS-1"
	mieruURI := "mieru://muser:mpass@mieru.example.com?port=9000&protocol=TCP#Mieru-1"

	joined := strings.Join([]string{
		ssURI, ssrURI, vmessURI, vlessURI, trojanURI,
		hy2URI, hy2ShortURI, tuicURI, anytlsURI, socksURI, mieruURI,
	}, "\n")

	encoded := base64.StdEncoding.EncodeToString([]byte(joined))
	sourceType, proxies, err := ParseContent([]byte(encoded))
	if err != nil {
		t.Fatalf("ParseContent(base64) failed: %v", err)
	}
	if sourceType != "uri_list" {
		t.Fatalf("expected sourceType uri_list, got %q", sourceType)
	}

	gotProtos := make([]string, 0, len(proxies))
	for _, p := range proxies {
		gotProtos = append(gotProtos, p.Protocol)
		if !json.Valid(p.RawJSON) {
			t.Fatalf("invalid RawJSON for %s", p.Name)
		}
		if p.Port <= 0 {
			t.Fatalf("expected positive port for %s (%s), got %d", p.Name, p.Protocol, p.Port)
		}
	}
	for _, want := range []string{"ss", "ssr", "vmess", "vless", "trojan", "hysteria2", "tuic", "anytls", "socks5", "mieru"} {
		if !slices.Contains(gotProtos, want) {
			t.Fatalf("missing protocol %q in parsed list: %v", want, gotProtos)
		}
	}
}

func TestParseUserInfoHeader(t *testing.T) {
	up, down, total, exp := ParseUserInfoHeader("upload=1024; download=2048; total=1048576; expire=1767225600")
	if up != 1024 || down != 2048 || total != 1048576 {
		t.Fatalf("unexpected byte counts: %d %d %d", up, down, total)
	}
	if exp == nil || exp.Unix() != 1767225600 {
		t.Fatalf("unexpected expire: %v", exp)
	}

	up, down, total, exp = ParseUserInfoHeader("upload=bad; download=-5; expire=0; total=500")
	if up != 0 || down != 0 || total != 500 || exp != nil {
		t.Fatalf("unexpected tolerant parse result: %d %d %d %v", up, down, total, exp)
	}
}

func TestFetchSubscription(t *testing.T) {
	var (
		gotUA     string
		gotCustom string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA = r.Header.Get("User-Agent")
		gotCustom = r.Header.Get("X-Test-Header")
		w.Header().Set("subscription-userinfo", "upload=111; download=222; total=9999; expire=1800000000")
		w.Header().Set("profile-update-interval", "12")
		_, _ = io.WriteString(w, "proxies:\n  - name: demo\n    type: http\n    server: proxy.example.com\n    port: 8080\n")
	}))
	defer srv.Close()

	// Blocked when allowPrivateIPs is false.
	if _, err := FetchSubscription(context.Background(), srv.URL, "", nil, false, true, 5*time.Second); err == nil {
		t.Fatalf("expected private loopback fetch to be blocked")
	}
	// Blocked metadata IP even when allowPrivateIPs is true.
	if _, err := FetchSubscription(context.Background(), "http://169.254.169.254/latest/meta-data/", "", nil, true, true, 2*time.Second); err == nil {
		t.Fatalf("expected metadata IP fetch to be blocked")
	}

	// Redirect to metadata IP must be blocked.
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	}))
	defer redirSrv.Close()
	if _, err := FetchSubscription(context.Background(), redirSrv.URL, "", nil, true, true, 5*time.Second); err == nil {
		t.Fatalf("expected redirect to metadata IP to be blocked")
	}

	// Allowed loopback fetch with default User-Agent and custom header.
	sub, err := FetchSubscription(context.Background(), srv.URL, "", map[string]string{"X-Test-Header": "ok-val"}, true, true, 5*time.Second)
	if err != nil {
		t.Fatalf("FetchSubscription failed: %v", err)
	}
	if gotUA != DefaultUserAgent {
		t.Fatalf("expected default UA %q, got %q", DefaultUserAgent, gotUA)
	}
	if gotCustom != "ok-val" {
		t.Fatalf("expected custom header ok-val, got %q", gotCustom)
	}
	if sub.SourceType != "yaml" || len(sub.Proxies) != 1 {
		t.Fatalf("unexpected sub: %+v", sub)
	}
	if sub.UploadBytes != 111 || sub.DownloadBytes != 222 || sub.TotalBytes != 9999 {
		t.Fatalf("unexpected userinfo: %+v", sub)
	}
	if sub.ExpireAt == nil || sub.ExpireAt.Unix() != 1800000000 {
		t.Fatalf("unexpected expireAt: %v", sub.ExpireAt)
	}
	if sub.UpdateIntervalMin != 720 {
		t.Fatalf("expected 720 min update interval, got %d", sub.UpdateIntervalMin)
	}
}

func TestRedactProxyJSON(t *testing.T) {
	raw := json.RawMessage(`{
		"name": "node-1",
		"type": "vless",
		"server": "node.example.com",
		"port": 443,
		"password": "secret-password-9999",
		"uuid": "11111111-2222-3333-4444-55555555abcd",
		"private-key": "priv-secret-key",
		"public-key": "pub-secret-key",
		"preshared-key": "psk-secret-value",
		"short-id": "abcdef12",
		"secret": "topsecret",
		"psk": "my-psk-value",
		"obfs-password": "obfs-secret-pass",
		"protocol-param": "proto-secret-param",
		"obfs-param": "obfs-secret-param",
		"token": "bearer-secret-tok",
		"auth-str": "auth-dash-secret",
		"auth_str": "auth-under-secret",
		"ws-opts": {
			"path": "/ws",
			"headers": {
				"Host": "cdn.example.com",
				"User-Agent": "CustomUA/1.0",
				"Authorization": "Bearer super-secret-jwt",
				"X-Api-Key": "apikey-secret-1234",
				"Cookie": "sid=cookie-secret"
			}
		}
	}`)
	redacted := RedactProxyJSON(raw)
	s := string(redacted)
	for _, leaked := range []string{
		"secret-password-9999",
		"11111111-2222-3333-4444-55555555abcd",
		"priv-secret-key",
		"pub-secret-key",
		"psk-secret-value",
		"abcdef12",
		"topsecret",
		"my-psk-value",
		"obfs-secret-pass",
		"proto-secret-param",
		"obfs-secret-param",
		"bearer-secret-tok",
		"auth-dash-secret",
		"auth-under-secret",
		"super-secret-jwt",
		"apikey-secret-1234",
		"cookie-secret",
	} {
		if strings.Contains(s, leaked) {
			t.Fatalf("redacted JSON leaked %q: %s", leaked, s)
		}
	}
	for _, kept := range []string{"node-1", "vless", "node.example.com", "cdn.example.com", "CustomUA/1.0"} {
		if !strings.Contains(s, kept) {
			t.Fatalf("redacted JSON dropped non-secret %q: %s", kept, s)
		}
	}
}

func TestSupportedProtocols(t *testing.T) {
	protos := SupportedProtocols()
	for _, want := range []string{"ss", "ssr", "vmess", "vless", "trojan", "hysteria", "hysteria2", "tuic", "wireguard", "snell", "anytls", "mieru", "naive", "http", "socks5", "ssh", "sudoku", "masque"} {
		if !slices.Contains(protos, want) {
			t.Fatalf("missing supported protocol %q", want)
		}
	}
	protos[0] = "mutated"
	if SupportedProtocols()[0] == "mutated" {
		t.Fatalf("SupportedProtocols must return a defensive copy")
	}
}

// startMockHTTPProxy starts a local HTTP proxy supporting both CONNECT tunneling and plain HTTP forwarding.
func startMockHTTPProxy(t *testing.T) (host string, port int, closeFn func()) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			destConn, err := net.DialTimeout("tcp", r.Host, 5*time.Second)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			hj, ok := w.(http.Hijacker)
			if !ok {
				_ = destConn.Close()
				http.Error(w, "hijack unsupported", http.StatusInternalServerError)
				return
			}
			clientConn, _, err := hj.Hijack()
			if err != nil {
				_ = destConn.Close()
				return
			}
			_, _ = io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n")
			go func() {
				defer func() { _ = destConn.Close() }()
				defer func() { _ = clientConn.Close() }()
				_, _ = io.Copy(destConn, clientConn)
			}()
			go func() {
				defer func() { _ = destConn.Close() }()
				defer func() { _ = clientConn.Close() }()
				_, _ = io.Copy(clientConn, destConn)
			}()
			return
		}
		targetURL := r.URL.String()
		if !strings.HasPrefix(targetURL, "http://") {
			targetURL = "http://" + r.Host + r.URL.RequestURI()
		}
		outReq, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL, r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		outReq.Header = r.Header.Clone()
		resp, err := http.DefaultTransport.RoundTrip(outReq)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer func() { _ = resp.Body.Close() }()
		for k, vals := range resp.Header {
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	u, err := url.Parse(srv.URL)
	if err != nil {
		srv.Close()
		t.Fatalf("parse mock proxy url: %v", err)
	}
	var p int
	_, _ = fmt.Sscanf(u.Port(), "%d", &p)
	return u.Hostname(), p, srv.Close
}

func TestTestProxyAndBatchTestEndToEnd(t *testing.T) {
	payload := bytes.Repeat([]byte("A"), 1<<20) // 1 MiB
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/generate_204":
			w.WriteHeader(http.StatusNoContent)
		case "/status_503":
			w.WriteHeader(http.StatusServiceUnavailable)
		case "/ip":
			_, _ = io.WriteString(w, "203.0.113.42\n")
		case "/download":
			w.Header().Set("Content-Type", "application/octet-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload)
		case "/slow":
			w.Header().Set("Content-Type", "application/octet-stream")
			w.WriteHeader(http.StatusOK)
			flusher, _ := w.(http.Flusher)
			chunk := bytes.Repeat([]byte("S"), 16*1024)
			for range 50 {
				if _, err := w.Write(chunk); err != nil {
					return
				}
				if flusher != nil {
					flusher.Flush()
				}
				select {
				case <-r.Context().Done():
					return
				case <-time.After(30 * time.Millisecond):
				}
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer target.Close()

	proxyHost, proxyPort, closeProxy := startMockHTTPProxy(t)
	defer closeProxy()

	mapping := map[string]any{
		"name":   "local-http-proxy",
		"type":   "http",
		"server": proxyHost,
		"port":   proxyPort,
	}

	res := TestProxy(context.Background(), mapping, TestOptions{
		TestURL:          target.URL + "/generate_204",
		ExpectedStatus:   "200-299,204",
		Timeout:          5 * time.Second,
		CheckSpeed:       true,
		SpeedTestURL:     target.URL + "/download",
		SpeedMaxBytes:    2 << 20,
		SpeedMaxDuration: 5 * time.Second,
		CheckExitIP:      true,
		ExitIPURL:        target.URL + "/ip",
		AllowPrivateIPs:  true,
		BlockMetadataIPs: true,
	})
	if !res.Available {
		t.Fatalf("expected proxy available, got error: %s", res.ErrorMsg)
	}
	if res.StatusCode != http.StatusNoContent {
		t.Fatalf("expected status 204, got %d", res.StatusCode)
	}
	if res.ExitIP != "203.0.113.42" {
		t.Fatalf("expected exit IP 203.0.113.42, got %q", res.ExitIP)
	}
	if res.SpeedBytes != int64(len(payload)) {
		t.Fatalf("expected %d speed bytes, got %d", len(payload), res.SpeedBytes)
	}
	if res.SpeedMbps <= 0 || res.SpeedMBps <= 0 || res.SpeedDurationS <= 0 {
		t.Fatalf("expected positive speed metrics, got %+v", res)
	}
	if res.SpeedError != "" {
		t.Fatalf("unexpected speed error: %s", res.SpeedError)
	}

	// Bounded speed test hitting SpeedMaxDuration cleanly.
	slowRes := TestProxy(context.Background(), mapping, TestOptions{
		TestURL:          target.URL + "/generate_204",
		Timeout:          5 * time.Second,
		CheckSpeed:       true,
		SpeedTestURL:     target.URL + "/slow",
		SpeedMaxBytes:    10 << 20,
		SpeedMaxDuration: 200 * time.Millisecond,
		AllowPrivateIPs:  true,
		BlockMetadataIPs: true,
	})
	if !slowRes.Available || slowRes.SpeedBytes <= 0 || slowRes.SpeedMbps <= 0 || slowRes.SpeedError != "" {
		t.Fatalf("expected bounded speed measurement without error, got %+v", slowRes)
	}

	// Unexpected status code fails availability.
	badStatus := TestProxy(context.Background(), mapping, TestOptions{
		TestURL:          target.URL + "/status_503",
		ExpectedStatus:   "204",
		Timeout:          5 * time.Second,
		AllowPrivateIPs:  true,
		BlockMetadataIPs: true,
	})
	if badStatus.Available || badStatus.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected unavailable 503 result, got %+v", badStatus)
	}

	// SSRF metadata IP blocked even when AllowPrivateIPs is true.
	ssrfRes := TestProxy(context.Background(), map[string]any{
		"name":   "meta-proxy",
		"type":   "http",
		"server": "169.254.169.254",
		"port":   80,
	}, TestOptions{
		TestURL:          target.URL + "/generate_204",
		AllowPrivateIPs:  true,
		BlockMetadataIPs: true,
	})
	if ssrfRes.Available || !strings.Contains(ssrfRes.ErrorMsg, "metadata") {
		t.Fatalf("expected metadata IP SSRF block, got %+v", ssrfRes)
	}

	// BatchTest calls onResult for every node.
	cfgBytes, _ := json.Marshal(mapping)
	badCfgBytes, _ := json.Marshal(map[string]any{
		"name":   "blocked-meta",
		"type":   "http",
		"server": "169.254.169.254",
		"port":   80,
	})
	nodes := []domain.ClashNode{
		{ID: "n1", Name: "ok-node", Protocol: "http", Server: proxyHost, Port: proxyPort, Config: cfgBytes},
		{ID: "n2", Name: "meta-node", Protocol: "http", Server: "169.254.169.254", Port: 80, Config: badCfgBytes},
	}
	var (
		mu       sync.Mutex
		streamed []string
	)
	results := BatchTest(context.Background(), nodes, TestOptions{
		TestURL:          target.URL + "/generate_204",
		Timeout:          5 * time.Second,
		AllowPrivateIPs:  true,
		BlockMetadataIPs: true,
	}, 0, func(r domain.ClashNodeTestResult) {
		mu.Lock()
		streamed = append(streamed, r.NodeID)
		mu.Unlock()
	})
	if len(results) != 2 || len(streamed) != 2 {
		t.Fatalf("expected 2 batch results and callbacks, got %d and %d", len(results), len(streamed))
	}
	if !results[0].Available || results[0].NodeID != "n1" {
		t.Fatalf("expected node n1 available, got %+v", results[0])
	}
	if results[1].Available || results[1].NodeID != "n2" {
		t.Fatalf("expected node n2 blocked/unavailable, got %+v", results[1])
	}
}
