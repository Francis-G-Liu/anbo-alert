package probe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/tidwall/gjson"
)

// NewNetWebProbers returns all 9 network and web protocol probers.
func NewNetWebProbers() []Prober {
	return []Prober{
		&httpProber{},
		&tlsProber{},
		&wsProber{},
		&tcpProber{},
		&udpProber{},
		&icmpProber{},
		&dnsProber{},
		&ntpProber{},
		&snmpProber{},
	}
}

// resolveSafeIP resolves host to a list of SSRF-validated IP addresses.
// It calls ValidateTargetHost first, then re-resolves and validates each IP
// to prevent DNS rebinding between validation and dial.
func resolveSafeIPs(ctx context.Context, host string, opts Options) ([]netip.Addr, error) {
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if host == "" {
		return nil, errors.New("host is required")
	}
	if err := ValidateTargetHost(ctx, host, opts); err != nil {
		return nil, err
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if err := checkAddr(addr, opts); err != nil {
			return nil, err
		}
		return []netip.Addr{addr.Unmap()}, nil
	}
	resolveCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(resolveCtx, "ip", host)
	if err != nil {
		return nil, fmt.Errorf("resolve %q: %w", host, err)
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("resolve %q: no IP addresses found", host)
	}
	validated := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		if err := checkAddr(ip, opts); err != nil {
			return nil, fmt.Errorf("resolved %s -> %s: %w", host, ip, err)
		}
		validated = append(validated, ip.Unmap())
	}
	return validated, nil
}

// safeDialContext returns a DialContext that validates resolved IPs against
// SSRF policy and dials the validated IP directly to prevent DNS rebinding.
func safeDialContext(opts Options) func(ctx context.Context, network, address string) (net.Conn, error) {
	d := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, fmt.Errorf("invalid target address %q: %w", address, err)
		}
		ips, err := resolveSafeIPs(ctx, host, opts)
		if err != nil {
			return nil, err
		}
		var lastErr error
		for _, ip := range ips {
			target := net.JoinHostPort(ip.String(), port)
			conn, dialErr := d.DialContext(ctx, network, target)
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		if lastErr == nil {
			lastErr = fmt.Errorf("no dialable addresses for %q", host)
		}
		return nil, lastErr
	}
}

func validateExpectSyntax(expect string) error {
	if expect == "" {
		return nil
	}
	if strings.HasPrefix(expect, "hex:") {
		if _, err := DecodePayload(expect); err != nil {
			return fmt.Errorf("invalid hex expect: %w", err)
		}
		return nil
	}
	if strings.HasPrefix(expect, "regex:") {
		if _, err := regexp.Compile(strings.TrimPrefix(expect, "regex:")); err != nil {
			return fmt.Errorf("invalid regex expect: %w", err)
		}
		return nil
	}
	if strings.HasPrefix(expect, "json:") {
		spec := strings.TrimPrefix(expect, "json:")
		path, _, _ := strings.Cut(spec, "=")
		if strings.TrimSpace(path) == "" {
			return errors.New("invalid json expect: path is required")
		}
	}
	return nil
}

// matchRichExpect supports substring, "regex:<pat>", "hex:<bytes>",
// and "json:<path>" / "json:<path>=<expected>" via gjson.
func matchRichExpect(data []byte, expect string) (bool, error) {
	if expect == "" {
		return true, nil
	}
	if strings.HasPrefix(expect, "json:") {
		if !gjson.ValidBytes(data) {
			return false, nil
		}
		spec := strings.TrimPrefix(expect, "json:")
		path, want, hasWant := strings.Cut(spec, "=")
		path = strings.TrimSpace(path)
		if path == "" {
			return false, errors.New("invalid json expect: path is required")
		}
		res := gjson.GetBytes(data, path)
		if !res.Exists() {
			return false, nil
		}
		if !hasWant {
			return true, nil
		}
		return res.String() == want || res.Raw == want, nil
	}
	return MatchExpect(data, expect)
}

func formatPreview(data []byte, forceHex bool, maxLen int) string {
	if len(data) == 0 {
		return ""
	}
	if forceHex || !utf8.Valid(data) || containsBinaryControl(data) {
		limit := maxLen / 2
		if limit <= 0 {
			limit = 128
		}
		if len(data) > limit {
			return fmt.Sprintf("%x...", data[:limit])
		}
		return fmt.Sprintf("%x", data)
	}
	return TruncateString(string(data), maxLen)
}

func containsBinaryControl(data []byte) bool {
	for _, b := range data {
		if b < 0x20 && b != '\n' && b != '\r' && b != '\t' {
			return true
		}
	}
	return false
}
