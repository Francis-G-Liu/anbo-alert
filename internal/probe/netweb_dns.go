package probe

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/miekg/dns"

	"anbo-alert/internal/domain"
)

const maxDoHResponseBytes = 65535

var allowedDNSRecordTypes = map[string]uint16{
	"A":     dns.TypeA,
	"AAAA":  dns.TypeAAAA,
	"CNAME": dns.TypeCNAME,
	"TXT":   dns.TypeTXT,
	"MX":    dns.TypeMX,
	"NS":    dns.TypeNS,
	"SRV":   dns.TypeSRV,
	"PTR":   dns.TypePTR,
	"SOA":   dns.TypeSOA,
	"CAA":   dns.TypeCAA,
}

type dnsConfig struct {
	Domain         string   `json:"domain"`
	RecordType     string   `json:"record_type"`
	Resolver       string   `json:"resolver"`
	Transport      string   `json:"transport"` // udp | tcp | dot | doh
	ExpectedRcode  string   `json:"expected_rcode"`
	ExpectedValues []string `json:"expected_values"`
	MatchMode      string   `json:"match_mode"` // any | all | regex | none
	TLSSkipVerify  bool     `json:"tls_skip_verify"`
}

type dnsProber struct{}

func (p *dnsProber) Type() domain.MonitorType { return domain.TypeDNS }

func (p *dnsProber) ValidateConfig(raw json.RawMessage) error {
	var cfg dnsConfig
	if err := UnmarshalConfig(raw, &cfg); err != nil {
		return err
	}
	if strings.TrimSpace(cfg.Domain) == "" {
		return errors.New("domain is required")
	}
	rt := strings.ToUpper(strings.TrimSpace(cfg.RecordType))
	if rt == "" {
		rt = "A"
	}
	if _, ok := allowedDNSRecordTypes[rt]; !ok {
		return fmt.Errorf("unsupported record_type %q", cfg.RecordType)
	}
	transport := strings.ToLower(strings.TrimSpace(cfg.Transport))
	resolver := strings.TrimSpace(cfg.Resolver)
	if transport == "" && (strings.HasPrefix(resolver, "http://") || strings.HasPrefix(resolver, "https://")) {
		transport = "doh"
	}
	switch transport {
	case "", "udp", "tcp", "dot":
	case "doh":
		if resolver == "" {
			return errors.New("resolver URL is required for doh transport")
		}
		u, err := url.Parse(resolver)
		if err != nil {
			return fmt.Errorf("invalid doh resolver url: %w", err)
		}
		if (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
			return errors.New("doh resolver must be a valid http:// or https:// URL")
		}
	default:
		return fmt.Errorf("unsupported transport %q (use udp, tcp, dot, or doh)", cfg.Transport)
	}
	mode := strings.ToLower(strings.TrimSpace(cfg.MatchMode))
	switch mode {
	case "", "any", "all", "regex", "none":
	default:
		return fmt.Errorf("unsupported match_mode %q (use any, all, regex, or none)", cfg.MatchMode)
	}
	if mode == "regex" {
		for _, pat := range cfg.ExpectedValues {
			if _, err := regexp.Compile(pat); err != nil {
				return fmt.Errorf("invalid regex in expected_values %q: %w", pat, err)
			}
		}
	}
	return nil
}

func (p *dnsProber) Probe(ctx context.Context, raw json.RawMessage, timeout time.Duration, opts Options) Result {
	var cfg dnsConfig
	if err := UnmarshalConfig(raw, &cfg); err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}
	if err := p.ValidateConfig(raw); err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}

	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	recordType := strings.ToUpper(strings.TrimSpace(cfg.RecordType))
	if recordType == "" {
		recordType = "A"
	}
	qtype := allowedDNSRecordTypes[recordType]
	domainName := dns.Fqdn(strings.TrimSpace(cfg.Domain))

	resolver := strings.TrimSpace(cfg.Resolver)
	transport := strings.ToLower(strings.TrimSpace(cfg.Transport))
	if transport == "" {
		if strings.HasPrefix(resolver, "http://") || strings.HasPrefix(resolver, "https://") {
			transport = "doh"
		} else {
			transport = "udp"
		}
	}

	if resolver == "" {
		sysCfg, err := dns.ClientConfigFromFile("/etc/resolv.conf")
		if err != nil || len(sysCfg.Servers) == 0 {
			return Result{OK: false, ErrorMsg: "resolver is required (could not read system /etc/resolv.conf)"}
		}
		resolver = sysCfg.Servers[0]
		if sysCfg.Port != "" {
			resolver = net.JoinHostPort(strings.Trim(resolver, "[]"), sysCfg.Port)
		}
	}

	expectedRcode := strings.ToUpper(strings.TrimSpace(cfg.ExpectedRcode))
	if expectedRcode == "" {
		expectedRcode = "NOERROR"
	}
	matchMode := strings.ToLower(strings.TrimSpace(cfg.MatchMode))
	if matchMode == "" {
		matchMode = "any"
	}

	msg := new(dns.Msg)
	msg.SetQuestion(domainName, qtype)
	msg.RecursionDesired = true

	var (
		resp     *dns.Msg
		rtt      time.Duration
		tlsState *tls.ConnectionState
		err      error
	)
	start := time.Now()
	if transport == "doh" {
		resp, rtt, tlsState, err = exchangeDoH(probeCtx, msg, resolver, timeout, cfg.TLSSkipVerify, opts)
	} else {
		resp, rtt, tlsState, err = exchangeDNS(probeCtx, msg, resolver, transport, timeout, cfg.TLSSkipVerify, opts)
	}
	total := time.Since(start)

	meta := map[string]any{
		"domain":      strings.TrimSuffix(domainName, "."),
		"record_type": recordType,
		"resolver":    resolver,
		"transport":   transport,
	}
	timing := map[string]float64{
		"rtt_ms":   RoundMS(rtt),
		"total_ms": RoundMS(total),
	}

	res := Result{
		OK:        true,
		LatencyMS: RoundMS(total),
		Timing:    timing,
		Meta:      meta,
	}
	if tlsState != nil {
		expAt, daysLeft, tlsMeta, _ := ParseTLSExpiry(*tlsState, 0)
		res.TLSExpiresAt = expAt
		res.TLSDaysLeft = daysLeft
		for k, v := range tlsMeta {
			meta[k] = v
		}
	}

	if err != nil {
		res.OK = false
		res.ErrorMsg = TruncateString(err.Error(), 512)
		return res
	}

	rcodeStr, ok := dns.RcodeToString[resp.Rcode]
	if !ok {
		rcodeStr = fmt.Sprintf("RCODE_%d", resp.Rcode)
	}
	meta["rcode"] = rcodeStr

	answers := make([]string, 0, len(resp.Answer))
	records := make([]map[string]any, 0, len(resp.Answer))
	for _, rr := range resp.Answer {
		val := formatDNSRecord(rr)
		answers = append(answers, val)
		records = append(records, map[string]any{
			"name":  strings.TrimSuffix(rr.Header().Name, "."),
			"type":  dns.TypeToString[rr.Header().Rrtype],
			"ttl":   rr.Header().Ttl,
			"value": val,
		})
	}
	meta["answers"] = answers
	meta["records"] = records

	if strings.ToUpper(rcodeStr) != expectedRcode {
		res.OK = false
		res.ErrorMsg = fmt.Sprintf("unexpected rcode %s (expected %s)", rcodeStr, expectedRcode)
		return res
	}

	if len(cfg.ExpectedValues) > 0 {
		matched, detail, err := matchDNSAnswers(answers, cfg.ExpectedValues, matchMode)
		if err != nil {
			res.OK = false
			res.ErrorMsg = err.Error()
			return res
		}
		if !matched {
			res.OK = false
			res.ErrorMsg = detail
			return res
		}
	}
	return res
}

func normalizeDNSResolverAddr(resolver, transport string) (addr, host string, err error) {
	defaultPort := "53"
	if transport == "dot" {
		defaultPort = "853"
	}
	resolver = strings.TrimSpace(resolver)
	if h, p, splitErr := net.SplitHostPort(resolver); splitErr == nil {
		return net.JoinHostPort(h, p), h, nil
	}
	host = strings.Trim(resolver, "[]")
	if host == "" {
		return "", "", errors.New("resolver host is required")
	}
	return net.JoinHostPort(host, defaultPort), host, nil
}

func exchangeDNS(ctx context.Context, msg *dns.Msg, resolver, transport string, timeout time.Duration, skipVerify bool, opts Options) (*dns.Msg, time.Duration, *tls.ConnectionState, error) {
	addr, host, err := normalizeDNSResolverAddr(resolver, transport)
	if err != nil {
		return nil, 0, nil, err
	}
	if err := ValidateTargetHost(ctx, host, opts); err != nil {
		return nil, 0, nil, err
	}

	network := "udp"
	if transport == "tcp" || transport == "dot" {
		network = "tcp"
	}

	rawConn, err := safeDialContext(opts)(ctx, network, addr)
	if err != nil {
		return nil, 0, nil, fmt.Errorf("dns dial %s (%s): %w", addr, transport, err)
	}
	defer rawConn.Close()

	dl, ok := ctx.Deadline()
	if !ok {
		dl = time.Now().Add(timeout)
	}
	_ = rawConn.SetDeadline(dl)

	var (
		conn     net.Conn = rawConn
		tlsState *tls.ConnectionState
		udpSize  uint16
	)
	if transport == "dot" {
		tlsConn := tls.Client(rawConn, &tls.Config{
			ServerName:         host,
			InsecureSkipVerify: skipVerify,
		})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			return nil, 0, nil, fmt.Errorf("dot tls handshake: %w", err)
		}
		st := tlsConn.ConnectionState()
		tlsState = &st
		conn = tlsConn
	} else if transport == "udp" {
		udpSize = dns.DefaultMsgSize
	}

	client := &dns.Client{
		Net:     network,
		Timeout: timeout,
	}
	dnsConn := &dns.Conn{
		Conn:    conn,
		UDPSize: udpSize,
	}
	resp, rtt, err := client.ExchangeWithConn(msg, dnsConn)
	if err != nil {
		return nil, rtt, tlsState, fmt.Errorf("dns exchange failed: %w", err)
	}
	return resp, rtt, tlsState, nil
}

func exchangeDoH(ctx context.Context, msg *dns.Msg, resolverURL string, timeout time.Duration, skipVerify bool, opts Options) (*dns.Msg, time.Duration, *tls.ConnectionState, error) {
	u, err := url.Parse(resolverURL)
	if err != nil {
		return nil, 0, nil, fmt.Errorf("invalid doh url: %w", err)
	}
	if err := ValidateTargetHost(ctx, u.Hostname(), opts); err != nil {
		return nil, 0, nil, err
	}

	packed, err := msg.Pack()
	if err != nil {
		return nil, 0, nil, fmt.Errorf("pack dns message: %w", err)
	}

	transport := &http.Transport{
		DisableKeepAlives: true,
		DialContext:       safeDialContext(opts),
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: skipVerify,
		},
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > 5 {
				return errors.New("doh exceeded max redirects")
			}
			return ValidateTargetHost(req.Context(), req.URL.Hostname(), opts)
		},
	}
	defer client.CloseIdleConnections()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(packed))
	if err != nil {
		return nil, 0, nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")

	start := time.Now()
	httpResp, err := client.Do(req)
	rtt := time.Since(start)
	if err != nil {
		return nil, rtt, nil, fmt.Errorf("doh request failed: %w", err)
	}
	defer httpResp.Body.Close()

	var tlsState *tls.ConnectionState
	if httpResp.TLS != nil {
		st := *httpResp.TLS
		tlsState = &st
	}
	if httpResp.StatusCode != http.StatusOK {
		return nil, rtt, tlsState, fmt.Errorf("doh server returned HTTP %d", httpResp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(httpResp.Body, maxDoHResponseBytes+1))
	if err != nil {
		return nil, rtt, tlsState, fmt.Errorf("read doh response: %w", err)
	}
	if len(body) > maxDoHResponseBytes {
		return nil, rtt, tlsState, errors.New("doh response exceeds maximum DNS message size")
	}
	resp := new(dns.Msg)
	if err := resp.Unpack(body); err != nil {
		return nil, rtt, tlsState, fmt.Errorf("unpack doh response: %w", err)
	}
	return resp, rtt, tlsState, nil
}

func formatDNSRecord(rr dns.RR) string {
	switch r := rr.(type) {
	case *dns.A:
		return r.A.String()
	case *dns.AAAA:
		return r.AAAA.String()
	case *dns.CNAME:
		return strings.TrimSuffix(r.Target, ".")
	case *dns.NS:
		return strings.TrimSuffix(r.Ns, ".")
	case *dns.PTR:
		return strings.TrimSuffix(r.Ptr, ".")
	case *dns.TXT:
		return strings.Join(r.Txt, "")
	case *dns.MX:
		return fmt.Sprintf("%d %s", r.Preference, strings.TrimSuffix(r.Mx, "."))
	case *dns.SRV:
		return fmt.Sprintf("%d %d %d %s", r.Priority, r.Weight, r.Port, strings.TrimSuffix(r.Target, "."))
	case *dns.SOA:
		return fmt.Sprintf("%s %s %d %d %d %d %d",
			strings.TrimSuffix(r.Ns, "."),
			strings.TrimSuffix(r.Mbox, "."),
			r.Serial, r.Refresh, r.Retry, r.Expire, r.Minttl)
	case *dns.CAA:
		return fmt.Sprintf("%d %s %s", r.Flag, r.Tag, r.Value)
	default:
		return rr.String()
	}
}

func matchDNSAnswers(answers, expected []string, mode string) (bool, string, error) {
	switch mode {
	case "any":
		for _, want := range expected {
			for _, ans := range answers {
				if strings.EqualFold(strings.TrimSuffix(ans, "."), strings.TrimSuffix(want, ".")) {
					return true, "", nil
				}
			}
		}
		return false, fmt.Sprintf("none of expected values %v matched answers %v", expected, answers), nil
	case "all":
		for _, want := range expected {
			found := false
			for _, ans := range answers {
				if strings.EqualFold(strings.TrimSuffix(ans, "."), strings.TrimSuffix(want, ".")) {
					found = true
					break
				}
			}
			if !found {
				return false, fmt.Sprintf("expected value %q not found in answers %v", want, answers), nil
			}
		}
		return true, "", nil
	case "regex":
		for _, pat := range expected {
			re, err := regexp.Compile(pat)
			if err != nil {
				return false, "", fmt.Errorf("invalid regex %q: %w", pat, err)
			}
			for _, ans := range answers {
				if re.MatchString(ans) {
					return true, "", nil
				}
			}
		}
		return false, fmt.Sprintf("no answer in %v matched regex %v", answers, expected), nil
	case "none":
		for _, forbidden := range expected {
			for _, ans := range answers {
				if strings.EqualFold(strings.TrimSuffix(ans, "."), strings.TrimSuffix(forbidden, ".")) {
					return false, fmt.Sprintf("forbidden value %q found in answers %v", forbidden, answers), nil
				}
			}
		}
		return true, "", nil
	default:
		return false, "", fmt.Errorf("unsupported match_mode %q", mode)
	}
}
