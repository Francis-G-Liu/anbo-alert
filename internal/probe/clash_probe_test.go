package probe

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"anbo-alert/internal/clash"
	"anbo-alert/internal/domain"
)

func TestClashProberValidateConfig(t *testing.T) {
	p := NewClashProber()
	if p.Type() != domain.TypeClashProxy {
		t.Fatalf("expected type %s, got %s", domain.TypeClashProxy, p.Type())
	}

	validCases := []string{
		`{"proxy":{"name":"p1","type":"http","server":"127.0.0.1","port":8080}}`,
		`{"proxy_uri":"ss://YWVzLTEyOC1nY206cGFzczEyMzQ=@example.com:8388#SS1","test_url":"https://www.gstatic.com/generate_204","speed_max_bytes":1048576,"speed_max_duration_sec":10}`,
	}
	for i, raw := range validCases {
		if err := p.ValidateConfig(json.RawMessage(raw)); err != nil {
			t.Fatalf("valid case %d failed: %v", i, err)
		}
	}

	invalidCases := []string{
		`{}`,
		`{"proxy":{"name":"bad","type":"not-a-real-type","server":"1.2.3.4","port":80}}`,
		`{"proxy_uri":"invalid://foo"}`,
		`{"proxy":{"type":"http","server":"127.0.0.1","port":8080},"test_url":"ftp://example.com/a"}`,
		`{"proxy":{"type":"http","server":"127.0.0.1","port":8080},"max_latency_ms":-1}`,
		`{"proxy":{"type":"http","server":"127.0.0.1","port":8080},"min_speed_mbps":-5}`,
		`{"proxy":{"type":"http","server":"127.0.0.1","port":8080},"speed_max_duration_sec":61}`,
		fmt.Sprintf(`{"proxy":{"type":"http","server":"127.0.0.1","port":8080},"speed_max_bytes":%d}`, clash.MaxSpeedMaxBytes+1),
	}
	for i, raw := range invalidCases {
		if err := p.ValidateConfig(json.RawMessage(raw)); err == nil {
			t.Fatalf("invalid case %d unexpectedly passed: %s", i, raw)
		}
	}
}

func startLocalConnectProxy(t *testing.T) (host string, port int, closeFn func()) {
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
		http.Error(w, "only CONNECT supported", http.StatusMethodNotAllowed)
	}))
	u, err := url.Parse(srv.URL)
	if err != nil {
		srv.Close()
		t.Fatalf("parse proxy url: %v", err)
	}
	var p int
	_, _ = fmt.Sscanf(u.Port(), "%d", &p)
	return u.Hostname(), p, srv.Close
}

func TestClashProberProbeEndToEnd(t *testing.T) {
	payload := bytes.Repeat([]byte("Z"), 512*1024) // 512 KiB
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/204":
			w.WriteHeader(http.StatusNoContent)
		case "/ip":
			_, _ = io.WriteString(w, "198.51.100.7\n")
		case "/dl":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer target.Close()

	proxyHost, proxyPort, closeProxy := startLocalConnectProxy(t)
	defer closeProxy()

	opts := Options{
		DefaultTimeout:   5 * time.Second,
		AllowPrivateIPs:  true,
		BlockMetadataIPs: true,
	}
	reg := NewRegistry(opts)
	p, ok := reg.Get(domain.TypeClashProxy)
	if !ok {
		t.Fatalf("TypeClashProxy not registered in NewRegistry")
	}

	// 1. Happy path with ExitIP and download speed.
	cfgOK, _ := json.Marshal(ClashConfig{
		Proxy: map[string]any{
			"name":   "e2e-proxy",
			"type":   "http",
			"server": proxyHost,
			"port":   proxyPort,
		},
		TestURL:             target.URL + "/204",
		ExpectedStatus:      "204",
		CheckExitIP:         true,
		ExitIPURL:           target.URL + "/ip",
		CheckSpeed:          true,
		SpeedTestURL:        target.URL + "/dl",
		SpeedMaxBytes:       1 << 20,
		SpeedMaxDurationSec: 5,
		MinSpeedMbps:        0.01,
	})
	res := p.Probe(context.Background(), cfgOK, 5*time.Second, opts)
	if !res.OK || res.Degraded {
		t.Fatalf("expected OK non-degraded result, got %+v", res)
	}
	if res.StatusCode != http.StatusNoContent {
		t.Fatalf("expected status 204, got %d", res.StatusCode)
	}
	if res.Meta["exit_ip"] != "198.51.100.7" {
		t.Fatalf("expected exit_ip 198.51.100.7, got %v", res.Meta["exit_ip"])
	}
	if res.Meta["protocol"] != "http" || res.Meta["server"] != proxyHost || res.Meta["port"] != proxyPort {
		t.Fatalf("unexpected meta: %+v", res.Meta)
	}
	if gotBytes, _ := res.Meta["speed_bytes"].(int64); gotBytes != int64(len(payload)) {
		t.Fatalf("expected speed_bytes %d, got %v", len(payload), res.Meta["speed_bytes"])
	}
	if gotMbps, _ := res.Meta["speed_mbps"].(float64); gotMbps <= 0 {
		t.Fatalf("expected positive speed_mbps, got %v", res.Meta["speed_mbps"])
	}
	if _, hasTTFB := res.Timing["ttfb_ms"]; !hasTTFB {
		t.Fatalf("expected ttfb_ms timing metric, got %+v", res.Timing)
	}

	// 2. min_speed_mbps breach -> degraded when fail_on_slow=false.
	cfgSlowDegrade, _ := json.Marshal(ClashConfig{
		Proxy: map[string]any{
			"name":   "e2e-proxy",
			"type":   "http",
			"server": proxyHost,
			"port":   proxyPort,
		},
		TestURL:             target.URL + "/204",
		CheckSpeed:          true,
		SpeedTestURL:        target.URL + "/dl",
		SpeedMaxBytes:       1 << 20,
		SpeedMaxDurationSec: 5,
		MinSpeedMbps:        1e9,
		FailOnSlow:          false,
	})
	resSlowDegrade := p.Probe(context.Background(), cfgSlowDegrade, 5*time.Second, opts)
	if !resSlowDegrade.OK || !resSlowDegrade.Degraded || !strings.Contains(resSlowDegrade.ErrorMsg, "speed") {
		t.Fatalf("expected degraded slow result, got %+v", resSlowDegrade)
	}

	// 3. min_speed_mbps breach -> down when fail_on_slow=true.
	cfgSlowFail, _ := json.Marshal(ClashConfig{
		Proxy: map[string]any{
			"name":   "e2e-proxy",
			"type":   "http",
			"server": proxyHost,
			"port":   proxyPort,
		},
		TestURL:             target.URL + "/204",
		CheckSpeed:          true,
		SpeedTestURL:        target.URL + "/dl",
		SpeedMaxBytes:       1 << 20,
		SpeedMaxDurationSec: 5,
		MinSpeedMbps:        1e9,
		FailOnSlow:          true,
	})
	resSlowFail := p.Probe(context.Background(), cfgSlowFail, 5*time.Second, opts)
	if resSlowFail.OK || resSlowFail.Degraded || !strings.Contains(resSlowFail.ErrorMsg, "speed") {
		t.Fatalf("expected failed slow result, got %+v", resSlowFail)
	}

	// 4. max_latency_ms breach -> degraded vs down.
	cfgLatDegrade, _ := json.Marshal(ClashConfig{
		Proxy: map[string]any{
			"name":   "e2e-proxy",
			"type":   "http",
			"server": proxyHost,
			"port":   proxyPort,
		},
		TestURL:      target.URL + "/204",
		MaxLatencyMS: 0.001,
		FailOnSlow:   false,
	})
	resLatDegrade := p.Probe(context.Background(), cfgLatDegrade, 5*time.Second, opts)
	if !resLatDegrade.OK || !resLatDegrade.Degraded || !strings.Contains(resLatDegrade.ErrorMsg, "latency") {
		t.Fatalf("expected degraded latency result, got %+v", resLatDegrade)
	}

	// 5. SSRF metadata IP blocked even when AllowPrivateIPs=true.
	cfgMeta, _ := json.Marshal(ClashConfig{
		Proxy: map[string]any{
			"name":   "meta",
			"type":   "http",
			"server": "169.254.169.254",
			"port":   80,
		},
		TestURL: target.URL + "/204",
	})
	resMeta := p.Probe(context.Background(), cfgMeta, 5*time.Second, opts)
	if resMeta.OK || !strings.Contains(resMeta.ErrorMsg, "metadata") {
		t.Fatalf("expected metadata block, got %+v", resMeta)
	}
}
