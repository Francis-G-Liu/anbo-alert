package probe

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"anbo-alert/internal/domain"

	"golang.org/x/crypto/ssh"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"
)

func localOpts() Options {
	return Options{
		DefaultTimeout:   3 * time.Second,
		AllowPrivateIPs:  true,
		BlockMetadataIPs: true,
		EnableDocker:     true,
	}
}

func appdbMustJSON(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal json: %v", err)
	}
	return b
}

func newSelfSignedTLSConfig(t *testing.T, validDays int) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-1 * time.Hour),
		NotAfter:     time.Now().Add(time.Duration(validDays) * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion:   tls.VersionTLS12,
	}
}

func closedLocalPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func listenLocal(t *testing.T, tlsCfg *tls.Config) (net.Listener, int) {
	t.Helper()
	var (
		ln  net.Listener
		err error
	)
	if tlsCfg != nil {
		ln, err = tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	} else {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
	}
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln, ln.Addr().(*net.TCPAddr).Port
}

func TestBuildCatalog_AllProtocols(t *testing.T) {
	caps := BuildCatalog(Options{EnableDocker: false}, false, "raw sockets denied")
	if len(caps) != len(domain.AllMonitorTypes) || len(caps) != 23 {
		t.Fatalf("expected 23 capabilities, got %d", len(caps))
	}
	for i, wantType := range domain.AllMonitorTypes {
		c := caps[i]
		if c.Type != wantType {
			t.Fatalf("index %d: got %s, want %s", i, c.Type, wantType)
		}
		if c.Category == "" || c.Name == "" || c.Description == "" {
			t.Fatalf("protocol %s missing metadata", c.Type)
		}
		if c.ConfigSchema["type"] != "object" {
			t.Fatalf("protocol %s schema missing type=object", c.Type)
		}
		props, ok := c.ConfigSchema["properties"].(map[string]any)
		if !ok || len(props) == 0 {
			t.Fatalf("protocol %s schema missing properties", c.Type)
		}
		switch c.Type {
		case domain.TypeICMP:
			if c.Available || c.UnavailableReason != "raw sockets denied" {
				t.Fatalf("unexpected icmp availability: %+v", c)
			}
		case domain.TypeDocker:
			if c.Available || c.RequiresPermission != domain.PermMonitorsDocker || c.RequiresEnv != "ANBO_ENABLE_DOCKER_PROBE=true" {
				t.Fatalf("unexpected docker capability: %+v", c)
			}
		case domain.TypeSNMP:
			if !c.Available || c.RequiresPermission != domain.PermMonitorsSNMP {
				t.Fatalf("unexpected snmp capability: %+v", c)
			}
		default:
			if !c.Available {
				t.Fatalf("protocol %s should be available", c.Type)
			}
		}
	}

	enabled := BuildCatalog(Options{EnableDocker: true}, true, "")
	for _, c := range enabled {
		if c.Type == domain.TypeDocker && !c.Available {
			t.Fatalf("docker should be available when EnableDocker=true")
		}
		if c.Type == domain.TypeICMP && !c.Available {
			t.Fatalf("icmp should be available when icmpAvail=true")
		}
	}
}

func TestAppDBProbers_ListAndSSRF(t *testing.T) {
	probers := NewAppDBProbers()
	if len(probers) != 13 {
		t.Fatalf("expected 13 appdb probers, got %d", len(probers))
	}
	byType := make(map[domain.MonitorType]Prober, len(probers))
	for _, p := range probers {
		byType[p.Type()] = p
	}

	privateOpts := Options{DefaultTimeout: time.Second, AllowPrivateIPs: false, BlockMetadataIPs: true, EnableDocker: true}
	metaOpts := Options{DefaultTimeout: time.Second, AllowPrivateIPs: true, BlockMetadataIPs: true, EnableDocker: true}

	cases := []struct {
		t   domain.MonitorType
		cfg any
	}{
		{domain.TypeGRPC, GRPCConfig{Target: "127.0.0.1:50051"}},
		{domain.TypeMQTT, MQTTConfig{Host: "127.0.0.1"}},
		{domain.TypeSMTP, MailConfig{Host: "127.0.0.1"}},
		{domain.TypeIMAP, MailConfig{Host: "127.0.0.1"}},
		{domain.TypePOP3, MailConfig{Host: "127.0.0.1"}},
		{domain.TypeSSH, SSHConfig{Host: "127.0.0.1"}},
		{domain.TypeFTP, FTPConfig{Host: "127.0.0.1"}},
		{domain.TypeRedis, RedisConfig{Host: "127.0.0.1"}},
		{domain.TypePostgres, PostgresConfig{Host: "127.0.0.1"}},
		{domain.TypeMySQL, MySQLConfig{Host: "127.0.0.1"}},
		{domain.TypeMongoDB, MongoConfig{Host: "127.0.0.1"}},
		{domain.TypeDocker, DockerConfig{Endpoint: "http://127.0.0.1:2375", Container: "web"}},
	}
	for _, tc := range cases {
		res := byType[tc.t].Probe(context.Background(), appdbMustJSON(t, tc.cfg), time.Second, privateOpts)
		if res.OK || !strings.Contains(res.ErrorMsg, "blocked by policy") {
			t.Fatalf("%s private IP should be blocked, got OK=%v err=%q", tc.t, res.OK, res.ErrorMsg)
		}
	}

	metaRes := byType[domain.TypeMQTT].Probe(context.Background(), appdbMustJSON(t, MQTTConfig{Host: "169.254.169.254"}), time.Second, metaOpts)
	if metaRes.OK || !strings.Contains(metaRes.ErrorMsg, "metadata") {
		t.Fatalf("metadata IP should be blocked, got OK=%v err=%q", metaRes.OK, metaRes.ErrorMsg)
	}
}

func TestGRPCProber_MockServer(t *testing.T) {
	p := &grpcProber{}
	if err := p.ValidateConfig(appdbMustJSON(t, GRPCConfig{Target: "unix:///tmp/grpc.sock"})); err == nil {
		t.Fatal("expected unix:// grpc target to fail validation")
	}
	if err := p.ValidateConfig(appdbMustJSON(t, GRPCConfig{Host: "127.0.0.1", ExpectedStatus: "BOGUS"})); err == nil {
		t.Fatal("expected invalid expected_status to fail validation")
	}

	startServer := func(tlsCfg *tls.Config) string {
		ln, _ := listenLocal(t, nil)
		var srvOpts []grpc.ServerOption
		if tlsCfg != nil {
			srvOpts = append(srvOpts, grpc.Creds(credentials.NewTLS(tlsCfg)))
		}
		srvOpts = append(srvOpts, grpc.UnaryInterceptor(func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
			md, _ := metadata.FromIncomingContext(ctx)
			if len(md.Get("x-probe")) == 0 || md.Get("x-probe")[0] != "anbo" {
				return nil, fmt.Errorf("missing x-probe metadata")
			}
			return handler(ctx, req)
		}))
		srv := grpc.NewServer(srvOpts...)
		hs := health.NewServer()
		hs.SetServingStatus("api.v1", healthpb.HealthCheckResponse_SERVING)
		hs.SetServingStatus("bad.v1", healthpb.HealthCheckResponse_NOT_SERVING)
		healthpb.RegisterHealthServer(srv, hs)
		go srv.Serve(ln)
		t.Cleanup(srv.Stop)
		return ln.Addr().String()
	}

	plainAddr := startServer(nil)
	res := p.Probe(context.Background(), appdbMustJSON(t, GRPCConfig{
		Target:   plainAddr,
		Service:  "api.v1",
		Metadata: map[string]string{"x-probe": "anbo"},
	}), 3*time.Second, localOpts())
	if !res.OK || res.Meta["serving_status"] != "SERVING" {
		t.Fatalf("expected plain grpc SERVING, got %+v", res)
	}

	badRes := p.Probe(context.Background(), appdbMustJSON(t, GRPCConfig{
		Target:   plainAddr,
		Service:  "bad.v1",
		Metadata: map[string]string{"x-probe": "anbo"},
	}), 3*time.Second, localOpts())
	if badRes.OK {
		t.Fatalf("expected NOT_SERVING to fail when expecting SERVING, got %+v", badRes)
	}

	matchBadRes := p.Probe(context.Background(), appdbMustJSON(t, GRPCConfig{
		Target:         plainAddr,
		Service:        "bad.v1",
		ExpectedStatus: "NOT_SERVING",
		Metadata:       map[string]string{"x-probe": "anbo"},
	}), 3*time.Second, localOpts())
	if !matchBadRes.OK {
		t.Fatalf("expected NOT_SERVING match to succeed, got %+v", matchBadRes)
	}

	tlsAddr := startServer(newSelfSignedTLSConfig(t, 5))
	tlsRes := p.Probe(context.Background(), appdbMustJSON(t, GRPCConfig{
		Target:        tlsAddr,
		Service:       "api.v1",
		TLS:           true,
		TLSSkipVerify: true,
		TLSWarnDays:   14,
		Metadata:      map[string]string{"x-probe": "anbo"},
	}), 3*time.Second, localOpts())
	if !tlsRes.OK || !tlsRes.Degraded || tlsRes.TLSDaysLeft == nil {
		t.Fatalf("expected degraded TLS grpc result with expiry, got %+v", tlsRes)
	}
}

func TestMQTTProber_MockBroker(t *testing.T) {
	p := &mqttProber{}
	if err := p.ValidateConfig(appdbMustJSON(t, MQTTConfig{Host: "127.0.0.1", Password: "secret"})); err == nil {
		t.Fatal("expected password without username to fail")
	}
	if err := p.ValidateConfig(appdbMustJSON(t, MQTTConfig{Host: "127.0.0.1", PublishTopic: "a/+/b"})); err == nil {
		t.Fatal("expected wildcard topic to fail")
	}

	serveMQTT := func(ln net.Listener, rc byte, wantUser, wantPass, wantTopic string) {
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					pktType, _, body, err := mqttReadPacket(c, 4096)
					if err != nil || pktType != mqttPktConnect || len(body) < 10 {
						return
					}
					if string(body[:6]) != "\x00\x04MQTT" || body[6] != 0x04 {
						_, _ = c.Write([]byte{0x20, 0x02, 0x00, 0x01})
						return
					}
					flags := body[7]
					pos := 10
					readStr := func() (string, bool) {
						if pos+2 > len(body) {
							return "", false
						}
						ln := int(binary.BigEndian.Uint16(body[pos : pos+2]))
						pos += 2
						if pos+ln > len(body) {
							return "", false
						}
						s := string(body[pos : pos+ln])
						pos += ln
						return s, true
					}
					if _, ok := readStr(); !ok { // clientID
						return
					}
					if flags&0x80 != 0 {
						u, ok := readStr()
						if !ok || (wantUser != "" && u != wantUser) {
							_, _ = c.Write([]byte{0x20, 0x02, 0x00, 0x04})
							return
						}
					}
					if flags&0x40 != 0 {
						pw, ok := readStr()
						if !ok || (wantPass != "" && pw != wantPass) {
							_, _ = c.Write([]byte{0x20, 0x02, 0x00, 0x04})
							return
						}
					}
					_, _ = c.Write([]byte{0x20, 0x02, 0x00, rc})
					if rc != 0 {
						return
					}
					for {
						pt, pf, pb, err := mqttReadPacket(c, 4096)
						if err != nil {
							return
						}
						switch pt {
						case mqttPktPingReq:
							_, _ = c.Write([]byte{0xD0, 0x00})
						case mqttPktPublish:
							if pf&0x06 != 0x02 { // require QoS 1
								return
							}
							tLen := int(binary.BigEndian.Uint16(pb[:2]))
							topic := string(pb[2 : 2+tLen])
							if wantTopic != "" && topic != wantTopic {
								return
							}
							pid := pb[2+tLen : 4+tLen]
							_, _ = c.Write([]byte{0x40, 0x02, pid[0], pid[1]})
						case mqttPktDisconnect:
							return
						}
					}
				}(conn)
			}
		}()
	}

	ln, port := listenLocal(t, nil)
	serveMQTT(ln, 0, "probe", "s3cr3t", "anbo/health")

	res := p.Probe(context.Background(), appdbMustJSON(t, MQTTConfig{
		Host:           "127.0.0.1",
		Port:           port,
		Username:       "probe",
		Password:       "s3cr3t",
		PublishTopic:   "anbo/health",
		PublishPayload: "ok",
	}), 3*time.Second, localOpts())
	if !res.OK || res.Meta["publish_acked"] != true {
		t.Fatalf("expected MQTT publish+ping OK, got %+v", res)
	}

	badRes := p.Probe(context.Background(), appdbMustJSON(t, MQTTConfig{
		Host:     "127.0.0.1",
		Port:     port,
		Username: "probe",
		Password: "wrong",
	}), 3*time.Second, localOpts())
	if badRes.OK || badRes.StatusCode != 4 {
		t.Fatalf("expected MQTT CONNACK code 4, got %+v", badRes)
	}

	tlsLn, tlsPort := listenLocal(t, newSelfSignedTLSConfig(t, 4))
	serveMQTT(tlsLn, 0, "", "", "")
	tlsRes := p.Probe(context.Background(), appdbMustJSON(t, MQTTConfig{
		Host:          "127.0.0.1",
		Port:          tlsPort,
		TLS:           true,
		TLSSkipVerify: true,
		TLSWarnDays:   10,
	}), 3*time.Second, localOpts())
	if !tlsRes.OK || !tlsRes.Degraded || tlsRes.TLSDaysLeft == nil {
		t.Fatalf("expected degraded TLS MQTT result, got %+v", tlsRes)
	}
}

func TestMailProbers_PlainSTARTTLSTLS(t *testing.T) {
	tlsCfg := newSelfSignedTLSConfig(t, 6)
	wantAuth := base64.StdEncoding.EncodeToString([]byte("\x00user\x00pass"))

	serveSMTP := func(ln net.Listener, allowSTARTTLS bool) {
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					br := bufio.NewReader(c)
					_, _ = fmt.Fprintf(c, "220 mock.smtp ESMTP ready\r\n")
					for {
						line, err := br.ReadString('\n')
						if err != nil {
							return
						}
						cmd := strings.TrimSpace(line)
						up := strings.ToUpper(cmd)
						switch {
						case strings.HasPrefix(up, "EHLO "):
							_, _ = fmt.Fprintf(c, "250-mock.smtp\r\n250-STARTTLS\r\n250 AUTH PLAIN\r\n")
						case up == "STARTTLS" && allowSTARTTLS:
							_, _ = fmt.Fprintf(c, "220 Ready to start TLS\r\n")
							tc := tls.Server(c, tlsCfg)
							if err := tc.Handshake(); err != nil {
								return
							}
							c = tc
							br = bufio.NewReader(c)
						case strings.HasPrefix(up, "AUTH PLAIN "):
							tok := strings.TrimSpace(cmd[len("AUTH PLAIN "):])
							if tok == wantAuth {
								_, _ = fmt.Fprintf(c, "235 2.7.0 Auth OK\r\n")
							} else {
								_, _ = fmt.Fprintf(c, "535 5.7.8 Auth failed\r\n")
							}
						case up == "QUIT":
							_, _ = fmt.Fprintf(c, "221 Bye\r\n")
							return
						default:
							_, _ = fmt.Fprintf(c, "500 Unknown\r\n")
						}
					}
				}(conn)
			}
		}()
	}

	smtpP := &smtpProber{}
	smtpLn, smtpPort := listenLocal(t, nil)
	serveSMTP(smtpLn, true)
	for _, mode := range []string{"plain", "starttls"} {
		res := smtpP.Probe(context.Background(), appdbMustJSON(t, MailConfig{
			Host:          "127.0.0.1",
			Port:          smtpPort,
			Mode:          mode,
			Username:      "user",
			Password:      "pass",
			TLSSkipVerify: true,
			TLSWarnDays:   14,
		}), 3*time.Second, localOpts())
		if !res.OK || res.Meta["auth_checked"] != true {
			t.Fatalf("smtp %s failed: %+v", mode, res)
		}
		if mode == "starttls" && (!res.Degraded || res.TLSDaysLeft == nil) {
			t.Fatalf("smtp starttls missing degraded TLS expiry: %+v", res)
		}
	}
	smtpTLSLn, smtpTLSPort := listenLocal(t, tlsCfg)
	serveSMTP(smtpTLSLn, false)
	if res := smtpP.Probe(context.Background(), appdbMustJSON(t, MailConfig{
		Host: "127.0.0.1", Port: smtpTLSPort, Mode: "tls", TLSSkipVerify: true, TLSWarnDays: 14,
	}), 3*time.Second, localOpts()); !res.OK || !res.Degraded {
		t.Fatalf("smtps failed: %+v", res)
	}

	// IMAP mock
	serveIMAP := func(ln net.Listener, allowSTARTTLS bool) {
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					br := bufio.NewReader(c)
					_, _ = fmt.Fprintf(c, "* OK IMAP mock ready\r\n")
					for {
						line, err := br.ReadString('\n')
						if err != nil {
							return
						}
						parts := strings.SplitN(strings.TrimSpace(line), " ", 3)
						if len(parts) < 2 {
							return
						}
						tag, cmd := parts[0], strings.ToUpper(parts[1])
						switch cmd {
						case "STARTTLS":
							if !allowSTARTTLS {
								_, _ = fmt.Fprintf(c, "%s NO disabled\r\n", tag)
								continue
							}
							_, _ = fmt.Fprintf(c, "%s OK Begin TLS\r\n", tag)
							tc := tls.Server(c, tlsCfg)
							if err := tc.Handshake(); err != nil {
								return
							}
							c = tc
							br = bufio.NewReader(c)
						case "LOGIN":
							if len(parts) == 3 && parts[2] == `"user" "p\"a\\ss"` {
								_, _ = fmt.Fprintf(c, "%s OK Logged in\r\n", tag)
							} else {
								_, _ = fmt.Fprintf(c, "%s NO Invalid credentials\r\n", tag)
							}
						case "LOGOUT":
							_, _ = fmt.Fprintf(c, "* BYE\r\n%s OK Logout\r\n", tag)
							return
						}
					}
				}(conn)
			}
		}()
	}
	imapP := &imapProber{}
	imapLn, imapPort := listenLocal(t, nil)
	serveIMAP(imapLn, true)
	for _, mode := range []string{"plain", "starttls"} {
		res := imapP.Probe(context.Background(), appdbMustJSON(t, MailConfig{
			Host:          "127.0.0.1",
			Port:          imapPort,
			Mode:          mode,
			Username:      "user",
			Password:      `p"a\ss`,
			TLSSkipVerify: true,
			TLSWarnDays:   14,
		}), 3*time.Second, localOpts())
		if !res.OK {
			t.Fatalf("imap %s failed: %+v", mode, res)
		}
		if mode == "starttls" && !res.Degraded {
			t.Fatalf("imap starttls expected degraded TLS expiry: %+v", res)
		}
	}
	imapTLSLn, imapTLSPort := listenLocal(t, tlsCfg)
	serveIMAP(imapTLSLn, false)
	if res := imapP.Probe(context.Background(), appdbMustJSON(t, MailConfig{
		Host: "127.0.0.1", Port: imapTLSPort, Mode: "tls", TLSSkipVerify: true, TLSWarnDays: 14,
	}), 3*time.Second, localOpts()); !res.OK || !res.Degraded {
		t.Fatalf("imaps failed: %+v", res)
	}

	// POP3 mock
	servePOP3 := func(ln net.Listener, allowSTLS bool) {
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					br := bufio.NewReader(c)
					_, _ = fmt.Fprintf(c, "+OK POP3 mock ready\r\n")
					var user string
					for {
						line, err := br.ReadString('\n')
						if err != nil {
							return
						}
						cmd := strings.TrimSpace(line)
						up := strings.ToUpper(cmd)
						switch {
						case up == "STLS" && allowSTLS:
							_, _ = fmt.Fprintf(c, "+OK Begin TLS\r\n")
							tc := tls.Server(c, tlsCfg)
							if err := tc.Handshake(); err != nil {
								return
							}
							c = tc
							br = bufio.NewReader(c)
						case strings.HasPrefix(up, "USER "):
							user = strings.TrimSpace(cmd[5:])
							_, _ = fmt.Fprintf(c, "+OK user accepted\r\n")
						case strings.HasPrefix(up, "PASS "):
							if user == "user" && strings.TrimSpace(cmd[5:]) == "pass" {
								_, _ = fmt.Fprintf(c, "+OK logged in\r\n")
							} else {
								_, _ = fmt.Fprintf(c, "-ERR invalid login\r\n")
							}
						case up == "QUIT":
							_, _ = fmt.Fprintf(c, "+OK bye\r\n")
							return
						default:
							_, _ = fmt.Fprintf(c, "-ERR unknown\r\n")
						}
					}
				}(conn)
			}
		}()
	}
	popP := &pop3Prober{}
	popLn, popPort := listenLocal(t, nil)
	servePOP3(popLn, true)
	for _, mode := range []string{"plain", "starttls"} {
		res := popP.Probe(context.Background(), appdbMustJSON(t, MailConfig{
			Host:          "127.0.0.1",
			Port:          popPort,
			Mode:          mode,
			Username:      "user",
			Password:      "pass",
			TLSSkipVerify: true,
			TLSWarnDays:   14,
		}), 3*time.Second, localOpts())
		if !res.OK {
			t.Fatalf("pop3 %s failed: %+v", mode, res)
		}
		if mode == "starttls" && !res.Degraded {
			t.Fatalf("pop3 starttls expected degraded TLS expiry: %+v", res)
		}
	}
	popTLSLn, popTLSPort := listenLocal(t, tlsCfg)
	servePOP3(popTLSLn, false)
	if res := popP.Probe(context.Background(), appdbMustJSON(t, MailConfig{
		Host: "127.0.0.1", Port: popTLSPort, Mode: "tls", TLSSkipVerify: true, TLSWarnDays: 14,
	}), 3*time.Second, localOpts()); !res.OK || !res.Degraded {
		t.Fatalf("pop3s failed: %+v", res)
	}
}

func TestSSHProber_MockServer(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate host key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	wantFP := ssh.FingerprintSHA256(signer.PublicKey())

	srvCfg := &ssh.ServerConfig{
		ServerVersion: "SSH-2.0-AnboTest_1.0",
		NoClientAuth:  false,
		PasswordCallback: func(_ ssh.ConnMetadata, _ []byte) (*ssh.Permissions, error) {
			return nil, errors.New("auth rejected")
		},
	}
	srvCfg.AddHostKey(signer)

	ln, port := listenLocal(t, nil)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				sc, _, _, err := ssh.NewServerConn(c, srvCfg)
				if err == nil && sc != nil {
					_ = sc.Close()
				}
			}(conn)
		}
	}()

	p := &sshProber{}
	res := p.Probe(context.Background(), appdbMustJSON(t, SSHConfig{
		Host:                  "127.0.0.1",
		Port:                  port,
		ExpectedBannerRegex:   `^SSH-2\.0-AnboTest_1\.0$`,
		ExpectedHostKeySHA256: wantFP,
	}), 3*time.Second, localOpts())
	if !res.OK || res.Meta["banner"] != "SSH-2.0-AnboTest_1.0" || res.Meta["host_key_sha256"] != wantFP {
		t.Fatalf("expected SSH handshake OK with captured banner & fingerprint, got %+v", res)
	}

	// Bare base64 fingerprint without SHA256: prefix should also match.
	bareFP := strings.TrimPrefix(wantFP, "SHA256:")
	if r := p.Probe(context.Background(), appdbMustJSON(t, SSHConfig{
		Host: "127.0.0.1", Port: port, ExpectedHostKeySHA256: bareFP,
	}), 3*time.Second, localOpts()); !r.OK {
		t.Fatalf("expected bare SHA256 pin match, got %+v", r)
	}

	if r := p.Probe(context.Background(), appdbMustJSON(t, SSHConfig{
		Host: "127.0.0.1", Port: port, ExpectedHostKeySHA256: "SHA256:wrongpin",
	}), 3*time.Second, localOpts()); r.OK || !strings.Contains(r.ErrorMsg, "mismatch") {
		t.Fatalf("expected host key mismatch failure, got %+v", r)
	}

	if r := p.Probe(context.Background(), appdbMustJSON(t, SSHConfig{
		Host: "127.0.0.1", Port: port, ExpectedBannerRegex: "OpenSSH",
	}), 3*time.Second, localOpts()); r.OK || !strings.Contains(r.ErrorMsg, "banner") {
		t.Fatalf("expected banner mismatch failure, got %+v", r)
	}
}

func TestFTPProber_PlainExplicitImplicitTLS(t *testing.T) {
	tlsCfg := newSelfSignedTLSConfig(t, 7)
	serveFTP := func(ln net.Listener, allowAuthTLS bool) {
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					br := bufio.NewReader(c)
					_, _ = fmt.Fprintf(c, "220-Welcome\r\n220 Mock FTP ready\r\n")
					var user string
					for {
						line, err := br.ReadString('\n')
						if err != nil {
							return
						}
						cmd := strings.TrimSpace(line)
						up := strings.ToUpper(cmd)
						switch {
						case up == "AUTH TLS" && allowAuthTLS:
							_, _ = fmt.Fprintf(c, "234 Proceed with TLS\r\n")
							tc := tls.Server(c, tlsCfg)
							if err := tc.Handshake(); err != nil {
								return
							}
							c = tc
							br = bufio.NewReader(c)
						case strings.HasPrefix(up, "USER "):
							user = strings.TrimSpace(cmd[5:])
							_, _ = fmt.Fprintf(c, "331 Password required\r\n")
						case strings.HasPrefix(up, "PASS "):
							if user == "ftpuser" && strings.TrimSpace(cmd[5:]) == "ftppass" {
								_, _ = fmt.Fprintf(c, "230 Logged in\r\n")
							} else {
								_, _ = fmt.Fprintf(c, "530 Login incorrect\r\n")
							}
						case up == "QUIT":
							_, _ = fmt.Fprintf(c, "221 Goodbye\r\n")
							return
						default:
							_, _ = fmt.Fprintf(c, "500 Unknown\r\n")
						}
					}
				}(conn)
			}
		}()
	}

	p := &ftpProber{}
	ln, port := listenLocal(t, nil)
	serveFTP(ln, true)
	for _, mode := range []string{"plain", "explicit_tls"} {
		res := p.Probe(context.Background(), appdbMustJSON(t, FTPConfig{
			Host:          "127.0.0.1",
			Port:          port,
			Mode:          mode,
			Username:      "ftpuser",
			Password:      "ftppass",
			TLSSkipVerify: true,
			TLSWarnDays:   14,
		}), 3*time.Second, localOpts())
		if !res.OK || res.Meta["auth_checked"] != true {
			t.Fatalf("ftp %s failed: %+v", mode, res)
		}
		if mode == "explicit_tls" && !res.Degraded {
			t.Fatalf("ftp explicit_tls expected degraded TLS expiry: %+v", res)
		}
	}

	badRes := p.Probe(context.Background(), appdbMustJSON(t, FTPConfig{
		Host: "127.0.0.1", Port: port, Mode: "plain", Username: "ftpuser", Password: "bad",
	}), 3*time.Second, localOpts())
	if badRes.OK || badRes.StatusCode != 530 {
		t.Fatalf("expected FTP 530 login failure, got %+v", badRes)
	}

	tlsLn, tlsPort := listenLocal(t, tlsCfg)
	serveFTP(tlsLn, false)
	if res := p.Probe(context.Background(), appdbMustJSON(t, FTPConfig{
		Host: "127.0.0.1", Port: tlsPort, Mode: "implicit_tls", TLSSkipVerify: true, TLSWarnDays: 14,
	}), 3*time.Second, localOpts()); !res.OK || !res.Degraded {
		t.Fatalf("ftps implicit_tls failed: %+v", res)
	}
}

func TestRedisProber_MockRESP2(t *testing.T) {
	readRESPArray := func(br *bufio.Reader) ([]string, error) {
		line, err := br.ReadString('\n')
		if err != nil {
			return nil, err
		}
		line = strings.TrimRight(line, "\r\n")
		if !strings.HasPrefix(line, "*") {
			return strings.Fields(line), nil
		}
		count, err := strconv.Atoi(line[1:])
		if err != nil {
			return nil, err
		}
		args := make([]string, 0, count)
		for i := 0; i < count; i++ {
			hdr, err := br.ReadString('\n')
			if err != nil {
				return nil, err
			}
			n, err := strconv.Atoi(strings.TrimSpace(hdr[1:]))
			if err != nil {
				return nil, err
			}
			buf := make([]byte, n+2)
			if _, err := io.ReadFull(br, buf); err != nil {
				return nil, err
			}
			args = append(args, string(buf[:n]))
		}
		return args, nil
	}

	serveRedis := func(ln net.Listener) {
		infoPayload := "# Server\r\nredis_version:7.2.5\r\nrole:master\r\n"
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					br := bufio.NewReader(c)
					for {
						args, err := readRESPArray(br)
						if err != nil || len(args) == 0 {
							return
						}
						switch strings.ToUpper(args[0]) {
						case "PING":
							_, _ = fmt.Fprintf(c, "+PONG\r\n")
						case "INFO":
							_, _ = fmt.Fprintf(c, "$%d\r\n%s\r\n", len(infoPayload), infoPayload)
						case "AUTH", "SELECT", "CLIENT":
							_, _ = fmt.Fprintf(c, "+OK\r\n")
						default:
							_, _ = fmt.Fprintf(c, "-ERR unknown command\r\n")
						}
					}
				}(conn)
			}
		}()
	}

	p := &redisProber{}
	ln, port := listenLocal(t, nil)
	serveRedis(ln)

	res := p.Probe(context.Background(), appdbMustJSON(t, RedisConfig{
		Host:                 "127.0.0.1",
		Port:                 port,
		ExpectedInfoContains: "redis_version:7.2.5",
	}), 3*time.Second, localOpts())
	if !res.OK || res.Meta["redis_version"] != "7.2.5" {
		t.Fatalf("expected redis OK with version 7.2.5, got %+v", res)
	}

	missRes := p.Probe(context.Background(), appdbMustJSON(t, RedisConfig{
		Host:                 "127.0.0.1",
		Port:                 port,
		ExpectedInfoContains: "redis_version:9.9.9",
	}), 3*time.Second, localOpts())
	if missRes.OK {
		t.Fatalf("expected INFO mismatch to fail, got %+v", missRes)
	}

	tlsLn, tlsPort := listenLocal(t, newSelfSignedTLSConfig(t, 5))
	serveRedis(tlsLn)
	tlsRes := p.Probe(context.Background(), appdbMustJSON(t, RedisConfig{
		Host:          "127.0.0.1",
		Port:          tlsPort,
		TLS:           true,
		TLSSkipVerify: true,
		TLSWarnDays:   14,
	}), 3*time.Second, localOpts())
	if !tlsRes.OK || !tlsRes.Degraded || tlsRes.TLSDaysLeft == nil {
		t.Fatalf("expected degraded TLS redis result, got %+v", tlsRes)
	}
}

func TestDockerProber_UnixHTTPAndPolicy(t *testing.T) {
	p := &dockerProber{}

	// Defense in depth when disabled.
	disabled := p.Probe(context.Background(), appdbMustJSON(t, DockerConfig{Container: "web"}), time.Second, Options{EnableDocker: false})
	if disabled.OK || !strings.Contains(disabled.ErrorMsg, "disabled") {
		t.Fatalf("expected docker disabled error, got %+v", disabled)
	}
	if err := p.ValidateConfig(appdbMustJSON(t, DockerConfig{Container: "../etc/passwd"})); err == nil {
		t.Fatal("expected path traversal container name to fail")
	}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/containers/web-healthy/json":
			if r.Header.Get("X-Token") != "secret" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"Id":"abcdef1234567890","Name":"/web-healthy","Image":"sha256:img","RestartCount":2,"Config":{"Image":"nginx:1.27"},"State":{"Status":"running","Running":true,"StartedAt":"2026-01-01T00:00:00Z","Health":{"Status":"healthy"}}}`))
		case "/containers/web-sick/json":
			_, _ = w.Write([]byte(`{"Id":"1234567890abcdef","Name":"/web-sick","Config":{"Image":"app:1"},"State":{"Status":"running","Running":true,"Health":{"Status":"unhealthy"}}}`))
		case "/containers/web-nohc/json":
			_, _ = w.Write([]byte(`{"Id":"9999999999990000","Name":"/web-nohc","Config":{"Image":"app:2"},"State":{"Status":"running","Running":true}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})

	httpSrv := httptest.NewServer(handler)
	t.Cleanup(httpSrv.Close)

	okRes := p.Probe(context.Background(), appdbMustJSON(t, DockerConfig{
		Endpoint:       httpSrv.URL,
		Container:      "web-healthy",
		RequireHealthy: true,
		Headers:        map[string]string{"X-Token": "secret"},
	}), 3*time.Second, localOpts())
	if !okRes.OK || okRes.Meta["health_status"] != "healthy" || okRes.Meta["container_id"] != "abcdef123456" {
		t.Fatalf("expected healthy docker container OK, got %+v", okRes)
	}

	sickRes := p.Probe(context.Background(), appdbMustJSON(t, DockerConfig{
		Endpoint:       httpSrv.URL,
		Container:      "web-sick",
		RequireHealthy: true,
	}), 3*time.Second, localOpts())
	if sickRes.OK || !strings.Contains(sickRes.ErrorMsg, "unhealthy") {
		t.Fatalf("expected unhealthy docker container failure, got %+v", sickRes)
	}

	noHCRes := p.Probe(context.Background(), appdbMustJSON(t, DockerConfig{
		Endpoint:       httpSrv.URL,
		Container:      "web-nohc",
		RequireHealthy: true,
	}), 3*time.Second, localOpts())
	if !noHCRes.OK || noHCRes.Meta["health_status"] != "none" {
		t.Fatalf("expected container without healthcheck to pass, got %+v", noHCRes)
	}

	notFound := p.Probe(context.Background(), appdbMustJSON(t, DockerConfig{
		Endpoint:  httpSrv.URL,
		Container: "missing",
	}), 3*time.Second, localOpts())
	if notFound.OK || notFound.StatusCode != 404 {
		t.Fatalf("expected 404 for missing container, got %+v", notFound)
	}

	// Unix socket test (use /tmp short dir to stay under macOS 104-byte sun_path limit).
	sockDir, err := os.MkdirTemp("/tmp", "anbo-*")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "d.sock")
	unixLn, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("unix listen: %v", err)
	}
	unixSrv := &http.Server{Handler: handler}
	go unixSrv.Serve(unixLn)
	t.Cleanup(func() { _ = unixSrv.Close() })

	unixRes := p.Probe(context.Background(), appdbMustJSON(t, DockerConfig{
		Endpoint:  "unix://" + sockPath,
		Container: "web-nohc",
	}), 3*time.Second, localOpts())
	if !unixRes.OK || unixRes.Meta["state"] != "running" {
		t.Fatalf("expected unix socket docker OK, got %+v", unixRes)
	}

	// HTTPS TLS endpoint test.
	tlsSrv := httptest.NewTLSServer(handler)
	t.Cleanup(tlsSrv.Close)
	tlsRes := p.Probe(context.Background(), appdbMustJSON(t, DockerConfig{
		Endpoint:      tlsSrv.URL,
		Container:     "web-nohc",
		TLSSkipVerify: true,
		TLSWarnDays:   3650,
	}), 3*time.Second, localOpts())
	if !tlsRes.OK || tlsRes.TLSDaysLeft == nil {
		t.Fatalf("expected https docker probe with TLS expiry, got %+v", tlsRes)
	}
}

func TestDBValidationAndClosedPort(t *testing.T) {
	closed := closedLocalPort(t)
	ctx := context.Background()

	pg := &postgresProber{}
	if err := pg.ValidateConfig(appdbMustJSON(t, PostgresConfig{Host: "db.example.com", SSLMode: "verify-full"})); err != nil {
		t.Fatalf("valid postgres config rejected: %v", err)
	}
	if err := pg.ValidateConfig(appdbMustJSON(t, PostgresConfig{Host: "db.example.com", ExpectedValue: "1"})); err == nil {
		t.Fatal("expected postgres expected_value without query to fail")
	}
	if err := pg.ValidateConfig(appdbMustJSON(t, PostgresConfig{Host: "db.example.com", SSLMode: "bogus"})); err == nil {
		t.Fatal("expected invalid postgres sslmode to fail")
	}
	if r := pg.Probe(ctx, appdbMustJSON(t, PostgresConfig{Host: "127.0.0.1", Port: closed, User: "u", Database: "d"}), time.Second, localOpts()); r.OK {
		t.Fatalf("expected postgres closed port to fail: %+v", r)
	}

	my := &mysqlProber{}
	if err := my.ValidateConfig(appdbMustJSON(t, MySQLConfig{Host: "db.example.com", TLS: "skip-verify"})); err != nil {
		t.Fatalf("valid mysql config rejected: %v", err)
	}
	if err := my.ValidateConfig(appdbMustJSON(t, MySQLConfig{DSN: "user:pass@unix(/tmp/mysql.sock)/db"})); err == nil {
		t.Fatal("expected mysql unix DSN to be rejected")
	}
	if err := my.ValidateConfig(appdbMustJSON(t, MySQLConfig{Host: "db.example.com", ExpectedValue: "1"})); err == nil {
		t.Fatal("expected mysql expected_value without query to fail")
	}
	if r := my.Probe(ctx, appdbMustJSON(t, MySQLConfig{Host: "127.0.0.1", Port: closed, User: "u", Database: "d"}), time.Second, localOpts()); r.OK {
		t.Fatalf("expected mysql closed port to fail: %+v", r)
	}

	mg := &mongoProber{}
	if err := mg.ValidateConfig(appdbMustJSON(t, MongoConfig{URI: "mongodb://mongo.example.com:27017/app"})); err != nil {
		t.Fatalf("valid mongo uri rejected: %v", err)
	}
	if err := mg.ValidateConfig(appdbMustJSON(t, MongoConfig{URI: "http://mongo.example.com"})); err == nil {
		t.Fatal("expected invalid mongo uri scheme to fail")
	}
	if r := mg.Probe(ctx, appdbMustJSON(t, MongoConfig{Host: "127.0.0.1", Port: closed}), 500*time.Millisecond, localOpts()); r.OK {
		t.Fatalf("expected mongo closed port to fail: %+v", r)
	}
}

func TestHeartbeatProber(t *testing.T) {
	p := &heartbeatProber{}
	if err := p.ValidateConfig(nil); err != nil {
		t.Fatalf("empty heartbeat config should be valid: %v", err)
	}
	if err := p.ValidateConfig(json.RawMessage(`{}`)); err != nil {
		t.Fatalf("{} heartbeat config should be valid: %v", err)
	}
	if err := p.ValidateConfig(json.RawMessage(`{"max_latency_ms": -5}`)); err == nil {
		t.Fatal("negative max_latency_ms should fail")
	}
	res := p.Probe(context.Background(), json.RawMessage(`{"expected_payload_contains":"ok"}`), time.Second, localOpts())
	if !res.OK || res.Meta["passive"] != true {
		t.Fatalf("unexpected heartbeat probe result: %+v", res)
	}
}
