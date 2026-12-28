package probe

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/miekg/dns"

	"anbo-alert/internal/domain"
)

func testAllowLocalOpts() Options {
	return Options{
		DefaultTimeout:   5 * time.Second,
		AllowPrivateIPs:  true,
		BlockMetadataIPs: true,
	}
}

func testBlockPrivateOpts() Options {
	return Options{
		DefaultTimeout:   5 * time.Second,
		AllowPrivateIPs:  false,
		BlockMetadataIPs: true,
	}
}

func findProber(t *testing.T, typ domain.MonitorType) Prober {
	t.Helper()
	for _, p := range NewNetWebProbers() {
		if p.Type() == typ {
			return p
		}
	}
	t.Fatalf("prober %q not found in NewNetWebProbers()", typ)
	return nil
}

func mustJSON(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal json: %v", err)
	}
	return b
}

func makeSelfSignedCert(t *testing.T, notBefore, notAfter time.Time, dnsNames []string, ips []net.IP) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "localhost"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
		IPAddresses:           ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
}

func TestNewNetWebProbersCountAndTypes(t *testing.T) {
	want := []domain.MonitorType{
		domain.TypeHTTP,
		domain.TypeTLS,
		domain.TypeWebSocket,
		domain.TypeTCP,
		domain.TypeUDP,
		domain.TypeICMP,
		domain.TypeDNS,
		domain.TypeNTP,
		domain.TypeSNMP,
	}
	got := NewNetWebProbers()
	if len(got) != len(want) {
		t.Fatalf("got %d probers, want %d", len(got), len(want))
	}
	seen := make(map[domain.MonitorType]bool, len(got))
	for _, p := range got {
		seen[p.Type()] = true
	}
	for _, typ := range want {
		if !seen[typ] {
			t.Errorf("missing prober type %q", typ)
		}
	}
}

func TestHTTPProber(t *testing.T) {
	p := findProber(t, domain.TypeHTTP)

	mux := http.NewServeMux()
	mux.HandleFunc("/ok", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Probe") != "anbo" {
			http.Error(w, "missing header", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok","healthy":true,"count":42}`))
	})
	mux.HandleFunc("/basic", func(w http.ResponseWriter, r *http.Request) {
		u, pass, ok := r.BasicAuth()
		if !ok || u != "alice" || pass != "secret" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte("basic-ok"))
	})
	mux.HandleFunc("/bearer", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok123" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte("bearer-ok"))
	})
	mux.HandleFunc("/redir", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/final", http.StatusFound)
	})
	mux.HandleFunc("/final", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("arrived"))
	})
	mux.HandleFunc("/loop", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/loop", http.StatusFound)
	})
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write(b)
	})
	mux.HandleFunc("/big", func(w http.ResponseWriter, r *http.Request) {
		chunk := bytes.Repeat([]byte("A"), 64*1024)
		for i := 0; i < 40; i++ {
			_, _ = w.Write(chunk)
		}
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	// JSON + keyword + regex + header + timing
	res := p.Probe(context.Background(), mustJSON(t, map[string]any{
		"url":             srv.URL + "/ok",
		"headers":         map[string]string{"X-Probe": "anbo"},
		"expected_status": "200-299,301",
		"keyword":         "healthy",
		"regex":           `"count":\s*42`,
		"json_path":       "status",
		"json_expected":   "ok",
	}), 5*time.Second, testAllowLocalOpts())
	if !res.OK {
		t.Fatalf("expected OK, got err=%q", res.ErrorMsg)
	}
	if res.StatusCode != 200 {
		t.Fatalf("status=%d, want 200", res.StatusCode)
	}
	for _, k := range []string{"dns_ms", "tcp_ms", "tls_ms", "ttfb_ms", "total_ms"} {
		if _, ok := res.Timing[k]; !ok {
			t.Errorf("missing timing key %q", k)
		}
	}

	// JSON boolean expected
	res = p.Probe(context.Background(), mustJSON(t, map[string]any{
		"url":           srv.URL + "/ok",
		"headers":       map[string]string{"X-Probe": "anbo"},
		"json_path":     "healthy",
		"json_expected": "true",
	}), 5*time.Second, testAllowLocalOpts())
	if !res.OK {
		t.Fatalf("expected bool json_path OK, got %q", res.ErrorMsg)
	}

	// keyword_negate fails when present
	res = p.Probe(context.Background(), mustJSON(t, map[string]any{
		"url":            srv.URL + "/ok",
		"headers":        map[string]string{"X-Probe": "anbo"},
		"keyword":        "healthy",
		"keyword_negate": true,
	}), 5*time.Second, testAllowLocalOpts())
	if res.OK {
		t.Fatal("expected failure on forbidden keyword")
	}

	// Basic auth
	res = p.Probe(context.Background(), mustJSON(t, map[string]any{
		"url":       srv.URL + "/basic",
		"auth_type": "basic",
		"auth_user": "alice",
		"auth_pass": "secret",
		"keyword":   "basic-ok",
	}), 5*time.Second, testAllowLocalOpts())
	if !res.OK {
		t.Fatalf("basic auth failed: %q", res.ErrorMsg)
	}

	// Bearer auth + POST
	res = p.Probe(context.Background(), mustJSON(t, map[string]any{
		"url":        srv.URL + "/bearer",
		"auth_type":  "bearer",
		"auth_token": "tok123",
		"keyword":    "bearer-ok",
	}), 5*time.Second, testAllowLocalOpts())
	if !res.OK {
		t.Fatalf("bearer auth failed: %q", res.ErrorMsg)
	}
	res = p.Probe(context.Background(), mustJSON(t, map[string]any{
		"url":             srv.URL + "/echo",
		"method":          "POST",
		"body":            "hello-post",
		"expected_status": "201",
		"keyword":         "hello-post",
	}), 5*time.Second, testAllowLocalOpts())
	if !res.OK || res.StatusCode != 201 {
		t.Fatalf("POST failed: ok=%v status=%d err=%q", res.OK, res.StatusCode, res.ErrorMsg)
	}

	// Redirect follow vs no-follow vs max_redirects
	res = p.Probe(context.Background(), mustJSON(t, map[string]any{
		"url":     srv.URL + "/redir",
		"keyword": "arrived",
	}), 5*time.Second, testAllowLocalOpts())
	if !res.OK || res.Meta["redirects"] != 1 {
		t.Fatalf("redirect follow failed: ok=%v meta=%v err=%q", res.OK, res.Meta, res.ErrorMsg)
	}
	followFalse := false
	res = p.Probe(context.Background(), mustJSON(t, map[string]any{
		"url":              srv.URL + "/redir",
		"follow_redirects": followFalse,
		"expected_status":  "302",
	}), 5*time.Second, testAllowLocalOpts())
	if !res.OK || res.StatusCode != 302 {
		t.Fatalf("no-follow failed: ok=%v status=%d err=%q", res.OK, res.StatusCode, res.ErrorMsg)
	}
	res = p.Probe(context.Background(), mustJSON(t, map[string]any{
		"url":           srv.URL + "/loop",
		"max_redirects": 2,
	}), 5*time.Second, testAllowLocalOpts())
	if res.OK {
		t.Fatal("expected redirect loop failure")
	}

	// Body truncation at 2 MB
	res = p.Probe(context.Background(), mustJSON(t, map[string]any{
		"url": srv.URL + "/big",
	}), 5*time.Second, testAllowLocalOpts())
	if !res.OK || res.Meta["body_truncated"] != true || res.Meta["content_length"] != maxHTTPBodyBytes {
		t.Fatalf("expected truncated 2MB body, got ok=%v meta=%v err=%q", res.OK, res.Meta, res.ErrorMsg)
	}

	// SSRF block
	res = p.Probe(context.Background(), mustJSON(t, map[string]any{
		"url": srv.URL + "/final",
	}), 5*time.Second, testBlockPrivateOpts())
	if res.OK {
		t.Fatal("expected SSRF block for loopback")
	}

	// HTTPS TLS expiry warn
	tlsSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("secure-ok"))
	}))
	tlsSrv.TLS = &tls.Config{
		Certificates: []tls.Certificate{
			makeSelfSignedCert(t, time.Now().Add(-time.Hour), time.Now().Add(5*24*time.Hour), []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")}),
		},
	}
	tlsSrv.StartTLS()
	defer tlsSrv.Close()

	res = p.Probe(context.Background(), mustJSON(t, map[string]any{
		"url":             tlsSrv.URL,
		"tls_skip_verify": true,
		"tls_warn_days":   10,
	}), 5*time.Second, testAllowLocalOpts())
	if !res.OK || !res.Degraded || res.TLSExpiresAt == nil || res.TLSDaysLeft == nil {
		t.Fatalf("expected degraded TLS warn, got ok=%v degraded=%v days=%v err=%q", res.OK, res.Degraded, res.TLSDaysLeft, res.ErrorMsg)
	}

	// ValidateConfig errors
	for _, bad := range []map[string]any{
		{"url": "ftp://example.com"},
		{"url": "http://example.com", "auth_type": "oauth"},
		{"url": "http://example.com", "regex": "["},
		{"url": "http://example.com", "max_redirects": -1},
		{"url": "http://example.com", "proxy_url": "file:///etc/passwd"},
	} {
		if err := p.ValidateConfig(mustJSON(t, bad)); err == nil {
			t.Errorf("expected ValidateConfig error for %v", bad)
		}
	}
}

func TestTLSProber(t *testing.T) {
	p := findProber(t, domain.TypeTLS)

	startTLS := func(cert tls.Certificate, maxVer uint16) (string, int, func()) {
		cfg := &tls.Config{
			Certificates: []tls.Certificate{cert},
			MaxVersion:   maxVer,
		}
		ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
		if err != nil {
			t.Fatalf("tls listen: %v", err)
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func(conn net.Conn) {
					defer conn.Close()
					_ = conn.(*tls.Conn).Handshake()
				}(c)
			}
		}()
		host, portStr, _ := net.SplitHostPort(ln.Addr().String())
		port, _ := strconv.Atoi(portStr)
		return host, port, func() {
			_ = ln.Close()
			<-done
		}
	}

	// Healthy cert
	goodCert := makeSelfSignedCert(t, time.Now().Add(-time.Hour), time.Now().Add(60*24*time.Hour), []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")})
	host, port, stop := startTLS(goodCert, 0)
	defer stop()

	res := p.Probe(context.Background(), mustJSON(t, map[string]any{
		"host":        host,
		"port":        port,
		"server_name": "localhost",
		"skip_verify": true,
		"warn_days":   14,
	}), 5*time.Second, testAllowLocalOpts())
	if !res.OK || res.Degraded {
		t.Fatalf("expected healthy TLS, got ok=%v degraded=%v err=%q", res.OK, res.Degraded, res.ErrorMsg)
	}
	if res.Meta["cert_subject"] != "localhost" || res.TLSDaysLeft == nil {
		t.Fatalf("missing cert meta: %v", res.Meta)
	}

	// Untrusted cert fails when skip_verify=false
	res = p.Probe(context.Background(), mustJSON(t, map[string]any{
		"host":        host,
		"port":        port,
		"skip_verify": false,
	}), 5*time.Second, testAllowLocalOpts())
	if res.OK {
		t.Fatal("expected untrusted self-signed cert to fail verification")
	}

	// Expiring soon -> Degraded
	warnCert := makeSelfSignedCert(t, time.Now().Add(-time.Hour), time.Now().Add(5*24*time.Hour), []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")})
	wHost, wPort, wStop := startTLS(warnCert, 0)
	defer wStop()
	res = p.Probe(context.Background(), mustJSON(t, map[string]any{
		"host":        wHost,
		"port":        wPort,
		"skip_verify": true,
		"warn_days":   14,
	}), 5*time.Second, testAllowLocalOpts())
	if !res.OK || !res.Degraded {
		t.Fatalf("expected degraded expiring cert, got ok=%v degraded=%v err=%q", res.OK, res.Degraded, res.ErrorMsg)
	}

	// Expired cert with skip_verify=true -> OK=false
	expCert := makeSelfSignedCert(t, time.Now().Add(-48*time.Hour), time.Now().Add(-time.Hour), []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")})
	eHost, ePort, eStop := startTLS(expCert, 0)
	defer eStop()
	res = p.Probe(context.Background(), mustJSON(t, map[string]any{
		"host":        eHost,
		"port":        ePort,
		"skip_verify": true,
	}), 5*time.Second, testAllowLocalOpts())
	if res.OK {
		t.Fatal("expected expired cert to fail even with skip_verify=true")
	}

	// MinVersion TLS1.3 against TLS1.2-only server fails
	vHost, vPort, vStop := startTLS(goodCert, tls.VersionTLS12)
	defer vStop()
	res = p.Probe(context.Background(), mustJSON(t, map[string]any{
		"host":        vHost,
		"port":        vPort,
		"min_version": "TLS1.3",
		"skip_verify": true,
	}), 5*time.Second, testAllowLocalOpts())
	if res.OK {
		t.Fatal("expected TLS1.3 min_version check to fail against TLS1.2 server")
	}

	// SSRF block
	res = p.Probe(context.Background(), mustJSON(t, map[string]any{
		"host": host,
		"port": port,
	}), 5*time.Second, testBlockPrivateOpts())
	if res.OK {
		t.Fatal("expected SSRF block")
	}
}

func TestWebSocketProber(t *testing.T) {
	p := findProber(t, domain.TypeWebSocket)

	upgrader := websocket.Upgrader{
		Subprotocols: []string{"chat"},
		CheckOrigin:  func(*http.Request) bool { return true },
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		mt, msg, err := conn.ReadMessage()
		if err != nil {
			return
		}
		_ = conn.WriteMessage(mt, msg)
	})

	srv := httptest.NewServer(handler)
	defer srv.Close()
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")

	// JSON match + subprotocol
	res := p.Probe(context.Background(), mustJSON(t, map[string]any{
		"url":            wsURL,
		"subprotocols":   []string{"chat"},
		"send_message":   `{"pong":true,"seq":7}`,
		"expect_message": "json:pong=true",
	}), 5*time.Second, testAllowLocalOpts())
	if !res.OK || res.StatusCode != http.StatusSwitchingProtocols || res.Meta["subprotocol"] != "chat" {
		t.Fatalf("ws json probe failed: ok=%v status=%d meta=%v err=%q", res.OK, res.StatusCode, res.Meta, res.ErrorMsg)
	}

	// Regex match
	res = p.Probe(context.Background(), mustJSON(t, map[string]any{
		"url":            wsURL,
		"send_message":   "hello-1234",
		"expect_message": `regex:hello-\d+`,
	}), 5*time.Second, testAllowLocalOpts())
	if !res.OK {
		t.Fatalf("ws regex probe failed: %q", res.ErrorMsg)
	}

	// Mismatch fails
	res = p.Probe(context.Background(), mustJSON(t, map[string]any{
		"url":            wsURL,
		"send_message":   "foo",
		"expect_message": "bar",
	}), 5*time.Second, testAllowLocalOpts())
	if res.OK {
		t.Fatal("expected ws mismatch failure")
	}

	// WSS extracts TLS expiry & warns
	wssSrv := httptest.NewUnstartedServer(handler)
	wssSrv.TLS = &tls.Config{
		Certificates: []tls.Certificate{
			makeSelfSignedCert(t, time.Now().Add(-time.Hour), time.Now().Add(4*24*time.Hour), []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")}),
		},
	}
	wssSrv.StartTLS()
	defer wssSrv.Close()
	wssURL := "wss" + strings.TrimPrefix(wssSrv.URL, "https")

	res = p.Probe(context.Background(), mustJSON(t, map[string]any{
		"url":             wssURL,
		"send_message":    "ping",
		"expect_message":  "ping",
		"tls_skip_verify": true,
		"tls_warn_days":   10,
	}), 5*time.Second, testAllowLocalOpts())
	if !res.OK || !res.Degraded || res.TLSExpiresAt == nil {
		t.Fatalf("expected wss degraded TLS warn, got ok=%v degraded=%v exp=%v err=%q", res.OK, res.Degraded, res.TLSExpiresAt, res.ErrorMsg)
	}

	// SSRF block
	res = p.Probe(context.Background(), mustJSON(t, map[string]any{
		"url": wsURL,
	}), 5*time.Second, testBlockPrivateOpts())
	if res.OK {
		t.Fatal("expected SSRF block")
	}
}

func TestTCPProber(t *testing.T) {
	p := findProber(t, domain.TypeTCP)

	// Banner server (keeps connection open to verify we don't hang waiting for EOF)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("tcp listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = conn.Write([]byte("SSH-2.0-AnboTest\r\n"))
				buf := make([]byte, 64)
				n, err := conn.Read(buf)
				if err == nil && n > 0 {
					_, _ = conn.Write(buf[:n])
				}
				time.Sleep(2 * time.Second)
			}(c)
		}
	}()
	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)

	// Regex banner match finishes fast
	start := time.Now()
	res := p.Probe(context.Background(), mustJSON(t, map[string]any{
		"host":   host,
		"port":   port,
		"expect": `regex:SSH-2\.0-Anbo`,
	}), 3*time.Second, testAllowLocalOpts())
	if !res.OK {
		t.Fatalf("tcp banner failed: %q", res.ErrorMsg)
	}
	if time.Since(start) > time.Second {
		t.Fatalf("tcp banner took too long (%v); likely waited for EOF", time.Since(start))
	}

	// Hex send & expect
	res = p.Probe(context.Background(), mustJSON(t, map[string]any{
		"host":   host,
		"port":   port,
		"send":   "hex:deadbeef",
		"expect": "hex:deadbeef",
	}), 3*time.Second, testAllowLocalOpts())
	if !res.OK {
		t.Fatalf("tcp hex probe failed: %q", res.ErrorMsg)
	}

	// SSRF block
	res = p.Probe(context.Background(), mustJSON(t, map[string]any{
		"host": host,
		"port": port,
	}), 3*time.Second, testBlockPrivateOpts())
	if res.OK {
		t.Fatal("expected SSRF block")
	}
}

func TestUDPProber(t *testing.T) {
	p := findProber(t, domain.TypeUDP)

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("udp listen: %v", err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], addr)
		}
	}()
	host, portStr, _ := net.SplitHostPort(pc.LocalAddr().String())
	port, _ := strconv.Atoi(portStr)

	// Echo with expect (expect_reply defaults true)
	res := p.Probe(context.Background(), mustJSON(t, map[string]any{
		"host":   host,
		"port":   port,
		"send":   "ping-udp",
		"expect": "ping-udp",
	}), 3*time.Second, testAllowLocalOpts())
	if !res.OK {
		t.Fatalf("udp echo failed: %q", res.ErrorMsg)
	}

	// Hex echo
	res = p.Probe(context.Background(), mustJSON(t, map[string]any{
		"host":   host,
		"port":   port,
		"send":   "hex:01020304",
		"expect": "hex:01020304",
	}), 3*time.Second, testAllowLocalOpts())
	if !res.OK {
		t.Fatalf("udp hex failed: %q", res.ErrorMsg)
	}

	// Fire and forget
	expectReplyFalse := false
	res = p.Probe(context.Background(), mustJSON(t, map[string]any{
		"host":         host,
		"port":         port,
		"send":         "fire",
		"expect_reply": expectReplyFalse,
	}), 3*time.Second, testAllowLocalOpts())
	if !res.OK {
		t.Fatalf("udp fire-and-forget failed: %q", res.ErrorMsg)
	}

	// Mismatch fails
	res = p.Probe(context.Background(), mustJSON(t, map[string]any{
		"host":   host,
		"port":   port,
		"send":   "hello",
		"expect": "world",
	}), 3*time.Second, testAllowLocalOpts())
	if res.OK {
		t.Fatal("expected udp mismatch failure")
	}

	// SSRF block
	res = p.Probe(context.Background(), mustJSON(t, map[string]any{
		"host": host,
		"port": port,
		"send": "x",
	}), 3*time.Second, testBlockPrivateOpts())
	if res.OK {
		t.Fatal("expected SSRF block")
	}
}

func TestICMPValidateAndDetect(t *testing.T) {
	p := findProber(t, domain.TypeICMP)

	if err := p.ValidateConfig(mustJSON(t, map[string]any{"host": "127.0.0.1", "count": 3, "max_loss_percent": 0})); err != nil {
		t.Fatalf("unexpected validate error: %v", err)
	}
	for _, bad := range []map[string]any{
		{"host": ""},
		{"host": "127.0.0.1", "count": 25},
		{"host": "127.0.0.1", "max_loss_percent": 150},
		{"host": "127.0.0.1", "packet_size": 2000},
	} {
		if err := p.ValidateConfig(mustJSON(t, bad)); err == nil {
			t.Errorf("expected ValidateConfig error for %v", bad)
		}
	}

	// SSRF block
	res := p.Probe(context.Background(), mustJSON(t, map[string]any{
		"host": "127.0.0.1",
	}), 2*time.Second, testBlockPrivateOpts())
	if res.OK {
		t.Fatal("expected SSRF block")
	}

	avail, reason := DetectICMP()
	if reason == "" {
		t.Fatalf("DetectICMP returned empty reason (avail=%v)", avail)
	}
	t.Logf("DetectICMP: available=%v reason=%q", avail, reason)
}

func TestDNSProber(t *testing.T) {
	p := findProber(t, domain.TypeDNS)

	mux := dns.NewServeMux()
	mux.HandleFunc("example.test.", func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		for _, q := range r.Question {
			switch q.Qtype {
			case dns.TypeA:
				m.Answer = append(m.Answer,
					&dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("93.184.216.34")},
					&dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120}, A: net.ParseIP("93.184.216.35")},
				)
			case dns.TypeTXT:
				m.Answer = append(m.Answer, &dns.TXT{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 300}, Txt: []string{"v=spf1 -all"}})
			case dns.TypeMX:
				m.Answer = append(m.Answer, &dns.MX{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeMX, Class: dns.ClassINET, Ttl: 300}, Preference: 10, Mx: "mail.example.test."})
			}
		}
		_ = w.WriteMsg(m)
	})
	mux.HandleFunc("missing.test.", func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Rcode = dns.RcodeNameError
		_ = w.WriteMsg(m)
	})

	// UDP DNS server
	udpPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("dns udp listen: %v", err)
	}
	udpSrv := &dns.Server{PacketConn: udpPC, Handler: mux}
	go udpSrv.ActivateAndServe()
	defer udpSrv.Shutdown()

	// TCP DNS server
	tcpLN, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("dns tcp listen: %v", err)
	}
	tcpSrv := &dns.Server{Listener: tcpLN, Handler: mux}
	go tcpSrv.ActivateAndServe()
	defer tcpSrv.Shutdown()

	// DoT DNS server
	dotCert := makeSelfSignedCert(t, time.Now().Add(-time.Hour), time.Now().Add(30*24*time.Hour), []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")})
	dotLN, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{dotCert}})
	if err != nil {
		t.Fatalf("dns dot listen: %v", err)
	}
	dotSrv := &dns.Server{Listener: dotLN, Handler: mux}
	go dotSrv.ActivateAndServe()
	defer dotSrv.Shutdown()

	// DoH server
	dohSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Content-Type") != "application/dns-message" {
			http.Error(w, "bad content type", http.StatusUnsupportedMediaType)
			return
		}
		body, _ := io.ReadAll(r.Body)
		req := new(dns.Msg)
		if err := req.Unpack(body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		resp := new(dns.Msg)
		resp.SetReply(req)
		resp.Answer = append(resp.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 45},
			A:   net.ParseIP("1.2.3.4"),
		})
		out, _ := resp.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(out)
	}))
	defer dohSrv.Close()

	// UDP A with match_mode all
	res := p.Probe(context.Background(), mustJSON(t, map[string]any{
		"domain":          "example.test",
		"record_type":     "A",
		"resolver":        udpPC.LocalAddr().String(),
		"transport":       "udp",
		"expected_values": []string{"93.184.216.34", "93.184.216.35"},
		"match_mode":      "all",
	}), 5*time.Second, testAllowLocalOpts())
	if !res.OK {
		t.Fatalf("dns udp A failed: %q", res.ErrorMsg)
	}

	// UDP TXT with regex
	res = p.Probe(context.Background(), mustJSON(t, map[string]any{
		"domain":          "example.test",
		"record_type":     "TXT",
		"resolver":        udpPC.LocalAddr().String(),
		"expected_values": []string{`^v=spf1`},
		"match_mode":      "regex",
	}), 5*time.Second, testAllowLocalOpts())
	if !res.OK {
		t.Fatalf("dns udp TXT regex failed: %q", res.ErrorMsg)
	}

	// UDP match_mode none fails when value is present
	res = p.Probe(context.Background(), mustJSON(t, map[string]any{
		"domain":          "example.test",
		"record_type":     "A",
		"resolver":        udpPC.LocalAddr().String(),
		"expected_values": []string{"93.184.216.34"},
		"match_mode":      "none",
	}), 5*time.Second, testAllowLocalOpts())
	if res.OK {
		t.Fatal("expected match_mode=none to fail when forbidden IP is returned")
	}

	// NXDOMAIN check
	res = p.Probe(context.Background(), mustJSON(t, map[string]any{
		"domain":         "missing.test",
		"record_type":    "A",
		"resolver":       udpPC.LocalAddr().String(),
		"expected_rcode": "NXDOMAIN",
	}), 5*time.Second, testAllowLocalOpts())
	if !res.OK || res.Meta["rcode"] != "NXDOMAIN" {
		t.Fatalf("dns NXDOMAIN failed: ok=%v meta=%v err=%q", res.OK, res.Meta, res.ErrorMsg)
	}

	// TCP MX
	res = p.Probe(context.Background(), mustJSON(t, map[string]any{
		"domain":          "example.test",
		"record_type":     "MX",
		"resolver":        tcpLN.Addr().String(),
		"transport":       "tcp",
		"expected_values": []string{"10 mail.example.test"},
		"match_mode":      "any",
	}), 5*time.Second, testAllowLocalOpts())
	if !res.OK {
		t.Fatalf("dns tcp MX failed: %q", res.ErrorMsg)
	}

	// DoT
	res = p.Probe(context.Background(), mustJSON(t, map[string]any{
		"domain":          "example.test",
		"record_type":     "A",
		"resolver":        dotLN.Addr().String(),
		"transport":       "dot",
		"tls_skip_verify": true,
		"expected_values": []string{"93.184.216.34"},
	}), 5*time.Second, testAllowLocalOpts())
	if !res.OK || res.TLSExpiresAt == nil {
		t.Fatalf("dns dot failed: ok=%v exp=%v err=%q", res.OK, res.TLSExpiresAt, res.ErrorMsg)
	}

	// DoH (auto-detected transport from URL)
	dohURL, _ := url.Parse(dohSrv.URL)
	res = p.Probe(context.Background(), mustJSON(t, map[string]any{
		"domain":          "example.test",
		"record_type":     "A",
		"resolver":        dohURL.String() + "/dns-query",
		"tls_skip_verify": true,
		"expected_values": []string{"1.2.3.4"},
	}), 5*time.Second, testAllowLocalOpts())
	if !res.OK || res.TLSExpiresAt == nil {
		t.Fatalf("dns doh failed: ok=%v exp=%v err=%q", res.OK, res.TLSExpiresAt, res.ErrorMsg)
	}

	// SSRF block on resolver
	res = p.Probe(context.Background(), mustJSON(t, map[string]any{
		"domain":   "example.test",
		"resolver": udpPC.LocalAddr().String(),
	}), 5*time.Second, testBlockPrivateOpts())
	if res.OK {
		t.Fatal("expected SSRF block on loopback resolver")
	}
}

func TestNTPProber(t *testing.T) {
	p := findProber(t, domain.TypeNTP)

	const ntpEpochOffset = 2208988800
	toNTPTimestamp := func(tm time.Time) uint64 {
		sec := uint64(tm.Unix() + ntpEpochOffset)
		frac := uint64(float64(tm.Nanosecond()) * (1 << 32) / 1e9)
		return (sec << 32) | frac
	}

	startNTP := func(skew time.Duration, stratum byte) (string, int, func()) {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("ntp listen: %v", err)
		}
		go func() {
			buf := make([]byte, 128)
			for {
				n, addr, err := pc.ReadFrom(buf)
				if err != nil {
					return
				}
				if n < 48 {
					continue
				}
				now := time.Now().Add(skew)
				resp := make([]byte, 48)
				resp[0] = (4 << 3) | 4 // LI=0, VN=4, Mode=4 (server)
				resp[1] = stratum
				resp[2] = 6               // poll
				resp[3] = 0xec // -20 signed int8 precision
				copy(resp[12:16], []byte("LOCL"))
				ts := toNTPTimestamp(now)
				binary.BigEndian.PutUint64(resp[16:24], ts)
				copy(resp[24:32], buf[40:48]) // originate = client transmit
				binary.BigEndian.PutUint64(resp[32:40], ts)
				binary.BigEndian.PutUint64(resp[40:48], ts)
				_, _ = pc.WriteTo(resp, addr)
			}
		}()
		host, portStr, _ := net.SplitHostPort(pc.LocalAddr().String())
		port, _ := strconv.Atoi(portStr)
		return host, port, func() { _ = pc.Close() }
	}

	// Normal offset -> OK
	host, port, stop := startNTP(0, 2)
	defer stop()
	res := p.Probe(context.Background(), mustJSON(t, map[string]any{
		"host":          host,
		"port":          port,
		"max_offset_ms": 500,
	}), 3*time.Second, testAllowLocalOpts())
	if !res.OK || res.Degraded {
		t.Fatalf("ntp ok failed: ok=%v degraded=%v meta=%v err=%q", res.OK, res.Degraded, res.Meta, res.ErrorMsg)
	}
	if res.Meta["stratum"] != uint8(2) {
		t.Fatalf("unexpected stratum: %#v", res.Meta["stratum"])
	}

	// Large offset -> Degraded when fail_on_offset=false
	sHost, sPort, sStop := startNTP(2*time.Second, 2)
	defer sStop()
	res = p.Probe(context.Background(), mustJSON(t, map[string]any{
		"host":           sHost,
		"port":           sPort,
		"max_offset_ms":  500,
		"fail_on_offset": false,
	}), 3*time.Second, testAllowLocalOpts())
	if !res.OK || !res.Degraded {
		t.Fatalf("expected ntp degraded on offset, got ok=%v degraded=%v err=%q", res.OK, res.Degraded, res.ErrorMsg)
	}

	// Large offset -> OK=false when fail_on_offset=true
	res = p.Probe(context.Background(), mustJSON(t, map[string]any{
		"host":           sHost,
		"port":           sPort,
		"max_offset_ms":  500,
		"fail_on_offset": true,
	}), 3*time.Second, testAllowLocalOpts())
	if res.OK {
		t.Fatal("expected ntp failure when fail_on_offset=true")
	}

	// Stratum 0 (Kiss-of-Death) fails Validate()
	kHost, kPort, kStop := startNTP(0, 0)
	defer kStop()
	res = p.Probe(context.Background(), mustJSON(t, map[string]any{
		"host": kHost,
		"port": kPort,
	}), 3*time.Second, testAllowLocalOpts())
	if res.OK {
		t.Fatal("expected stratum 0 NTP response to fail validation")
	}

	// SSRF block
	res = p.Probe(context.Background(), mustJSON(t, map[string]any{
		"host": host,
		"port": port,
	}), 3*time.Second, testBlockPrivateOpts())
	if res.OK {
		t.Fatal("expected SSRF block")
	}
}

// Minimal BER helpers to build a real SNMPv2c GetResponse for gosnmp client tests.
func berLen(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)}
	}
	var b []byte
	for v := n; v > 0; v >>= 8 {
		b = append([]byte{byte(v & 0xff)}, b...)
	}
	return append([]byte{0x80 | byte(len(b))}, b...)
}

func berTLV(tag byte, val []byte) []byte {
	out := make([]byte, 0, 1+5+len(val))
	out = append(out, tag)
	out = append(out, berLen(len(val))...)
	out = append(out, val...)
	return out
}

func berReadLen(data []byte) (int, int) {
	if data[0] < 0x80 {
		return int(data[0]), 1
	}
	nbytes := int(data[0] & 0x7f)
	val := 0
	for i := 0; i < nbytes; i++ {
		val = (val << 8) | int(data[1+i])
	}
	return val, 1 + nbytes
}

func berReadTLV(data []byte) (tag byte, val []byte, rest []byte) {
	tag = data[0]
	l, n := berReadLen(data[1:])
	start := 1 + n
	return tag, data[start : start+l], data[start+l:]
}

func TestSNMPProber(t *testing.T) {
	p := findProber(t, domain.TypeSNMP)

	// ValidateConfig edge cases
	for _, bad := range []map[string]any{
		{"host": ""},
		{"host": "127.0.0.1", "version": "4"},
		{"host": "127.0.0.1", "version": "3"},
		{"host": "127.0.0.1", "version": "3", "v3_username": "u", "v3_auth_proto": "SHA256"},
		{"host": "127.0.0.1", "version": "3", "v3_username": "u", "v3_priv_proto": "AES", "v3_priv_pass": "secret123"},
		{"host": "127.0.0.1", "oids": []string{"not.an.oid"}},
		{"host": "127.0.0.1", "min_value": 10, "max_value": 5},
	} {
		if err := p.ValidateConfig(mustJSON(t, bad)); err == nil {
			t.Errorf("expected ValidateConfig error for %v", bad)
		}
	}
	if err := p.ValidateConfig(mustJSON(t, map[string]any{
		"host":          "127.0.0.1",
		"version":       "3",
		"v3_username":   "monitor",
		"v3_auth_proto": "SHA256",
		"v3_auth_pass":  "authpass1",
		"v3_priv_proto": "AES256",
		"v3_priv_pass":  "privpass1",
		"oids":          []string{"1.3.6.1.2.1.1.3.0"},
	})); err != nil {
		t.Fatalf("unexpected v3 validate error: %v", err)
	}

	// Minimal SNMPv2c UDP mock responder echoing Integer 42 for requested OID
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("snmp listen: %v", err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, msgBody, _ := berReadTLV(buf[:n])
			_, verBytes, rest := berReadTLV(msgBody)
			_, commBytes, rest := berReadTLV(rest)
			_, pduBody, _ := berReadTLV(rest)
			_, reqIDBytes, rest := berReadTLV(pduBody)
			_, _, rest = berReadTLV(rest) // errStatus
			_, _, rest = berReadTLV(rest) // errIndex
			_, vbListBody, _ := berReadTLV(rest)
			_, firstVB, _ := berReadTLV(vbListBody)
			_, oidBytes, _ := berReadTLV(firstVB)

			var valTLV []byte
			if string(commBytes) == "missing" {
				valTLV = berTLV(0x81, nil) // NoSuchInstance
			} else {
				valTLV = berTLV(0x02, []byte{42}) // Integer 42
			}
			vb := berTLV(0x30, append(berTLV(0x06, oidBytes), valTLV...))
			vbl := berTLV(0x30, vb)
			pdu := bytes.Join([][]byte{
				berTLV(0x02, reqIDBytes),
				berTLV(0x02, []byte{0}),
				berTLV(0x02, []byte{0}),
				vbl,
			}, nil)
			pkt := bytes.Join([][]byte{
				berTLV(0x02, verBytes),
				berTLV(0x04, commBytes),
				berTLV(0xa2, pdu), // GetResponse
			}, nil)
			_, _ = pc.WriteTo(berTLV(0x30, pkt), addr)
		}
	}()
	host, portStr, _ := net.SplitHostPort(pc.LocalAddr().String())
	port, _ := strconv.Atoi(portStr)

	// Valid SNMPv2c Get with min/max & expect
	res := p.Probe(context.Background(), mustJSON(t, map[string]any{
		"host":      host,
		"port":      port,
		"version":   "2c",
		"community": "public",
		"oids":      []string{"1.3.6.1.2.1.1.3.0"},
		"expect":    "42",
		"min_value": 10,
		"max_value": 100,
	}), 3*time.Second, testAllowLocalOpts())
	if !res.OK {
		t.Fatalf("snmp get failed: %q", res.ErrorMsg)
	}
	oidsMap, ok := res.Meta["oids"].(map[string]any)
	if !ok || fmt.Sprint(oidsMap["1.3.6.1.2.1.1.3.0"]) != "42" {
		t.Fatalf("unexpected snmp meta oids: %#v", res.Meta["oids"])
	}

	// Out of max_value range fails
	res = p.Probe(context.Background(), mustJSON(t, map[string]any{
		"host":      host,
		"port":      port,
		"version":   "2c",
		"max_value": 10,
	}), 3*time.Second, testAllowLocalOpts())
	if res.OK {
		t.Fatal("expected max_value failure")
	}

	// NoSuchInstance fails
	res = p.Probe(context.Background(), mustJSON(t, map[string]any{
		"host":      host,
		"port":      port,
		"version":   "2c",
		"community": "missing",
	}), 3*time.Second, testAllowLocalOpts())
	if res.OK || !strings.Contains(res.ErrorMsg, "noSuchInstance") {
		t.Fatalf("expected noSuchInstance error, got ok=%v err=%q", res.OK, res.ErrorMsg)
	}

	// SSRF block
	res = p.Probe(context.Background(), mustJSON(t, map[string]any{
		"host": host,
		"port": port,
	}), 3*time.Second, testBlockPrivateOpts())
	if res.OK {
		t.Fatal("expected SSRF block")
	}
}
