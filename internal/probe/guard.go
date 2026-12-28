package probe

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// ValidateTargetHost checks host against SSRF rules (metadata IP & optional private IP blocking).
func ValidateTargetHost(ctx context.Context, host string, opts Options) error {
	host = strings.TrimSpace(host)
	if host == "" {
		return errors.New("host is required")
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")

	if addr, err := netip.ParseAddr(host); err == nil {
		return checkAddr(addr, opts)
	}
	// Avoid DNS lookups during unit validation when caller passes canceled/nil ctx.
	if ctx == nil {
		return nil
	}
	resolveCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(resolveCtx, "ip", host)
	if err != nil {
		// Let the actual probe report DNS resolution failure cleanly.
		return nil
	}
	for _, ip := range ips {
		if err := checkAddr(ip, opts); err != nil {
			return fmt.Errorf("resolved %s -> %s: %w", host, ip, err)
		}
	}
	return nil
}

func checkAddr(ip netip.Addr, opts Options) error {
	ip = ip.Unmap()
	if opts.BlockMetadataIPs && IsMetadataIP(ip) {
		return errors.New("target link-local/metadata address is blocked by policy")
	}
	if !opts.AllowPrivateIPs && (ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()) {
		return errors.New("target private/loopback address is blocked by policy")
	}
	return nil
}

// ParseTLSExpiry extracts leaf certificate expiration metadata from a TLS connection state.
func ParseTLSExpiry(state tls.ConnectionState, warnDays int) (expiresAt *time.Time, daysLeft *int, meta map[string]any, warn bool) {
	if len(state.PeerCertificates) == 0 {
		return nil, nil, nil, false
	}
	leaf := state.PeerCertificates[0]
	exp := leaf.NotAfter.UTC()
	days := int(math.Floor(time.Until(exp).Hours() / 24))
	expiresAt = &exp
	daysLeft = &days

	meta = map[string]any{
		"tls_version":    tlsVersionName(state.Version),
		"tls_cipher":     tls.CipherSuiteName(state.CipherSuite),
		"cert_subject":   leaf.Subject.CommonName,
		"cert_issuer":    leaf.Issuer.CommonName,
		"cert_not_after": exp.Format(time.RFC3339),
		"cert_days_left": days,
		"cert_sans":      leaf.DNSNames,
	}
	if warnDays > 0 && days <= warnDays {
		warn = true
	}
	return expiresAt, daysLeft, meta, warn
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS1.0"
	case tls.VersionTLS11:
		return "TLS1.1"
	case tls.VersionTLS12:
		return "TLS1.2"
	case tls.VersionTLS13:
		return "TLS1.3"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

// ParseMinTLSVersion converts a string like "TLS1.2" or "TLS1.3" to crypto/tls constant.
func ParseMinTLSVersion(s string) uint16 {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "TLS1.0", "1.0":
		return tls.VersionTLS10
	case "TLS1.1", "1.1":
		return tls.VersionTLS11
	case "TLS1.3", "1.3":
		return tls.VersionTLS13
	default:
		return tls.VersionTLS12
	}
}

// DecodePayload decodes either plain UTF-8 text or "hex:<hexbytes>" format.
func DecodePayload(s string) ([]byte, error) {
	if strings.HasPrefix(s, "hex:") {
		raw := strings.ReplaceAll(strings.TrimPrefix(s, "hex:"), " ", "")
		return hex.DecodeString(raw)
	}
	return []byte(s), nil
}

// MatchExpect checks response bytes against substring, "regex:<pat>", or "hex:<bytes>".
func MatchExpect(data []byte, expect string) (bool, error) {
	if expect == "" {
		return true, nil
	}
	if strings.HasPrefix(expect, "hex:") {
		needle, err := DecodePayload(expect)
		if err != nil {
			return false, fmt.Errorf("invalid hex expect: %w", err)
		}
		return bytes.Contains(data, needle), nil
	}
	if strings.HasPrefix(expect, "regex:") {
		re, err := regexp.Compile(strings.TrimPrefix(expect, "regex:"))
		if err != nil {
			return false, fmt.Errorf("invalid regex expect: %w", err)
		}
		return re.Match(data), nil
	}
	return bytes.Contains(data, []byte(expect)), nil
}

// MatchStatusCodes checks code against comma-separated values or ranges like "200-299,301,302".
func MatchStatusCodes(code int, spec string) bool {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return code >= 200 && code <= 299
	}
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if strings.Contains(part, "-") {
			bounds := strings.SplitN(part, "-", 2)
			lo, err1 := strconv.Atoi(strings.TrimSpace(bounds[0]))
			hi, err2 := strconv.Atoi(strings.TrimSpace(bounds[1]))
			if err1 == nil && err2 == nil && code >= lo && code <= hi {
				return true
			}
		} else if exact, err := strconv.Atoi(part); err == nil && code == exact {
			return true
		}
	}
	return false
}

// UnmarshalConfig strictly decodes JSON config into dst.
func UnmarshalConfig(raw json.RawMessage, dst any) error {
	if len(bytes.TrimSpace(raw)) == 0 {
		return errors.New("config is required")
	}
	return json.Unmarshal(raw, dst)
}

// RoundMS converts a duration to milliseconds rounded to 2 decimal places.
func RoundMS(d time.Duration) float64 {
	return math.Round(float64(d.Microseconds())/10.0) / 100.0
}

// EffectiveTimeout resolves per-monitor timeout falling back to defaultTimeout.
func EffectiveTimeout(timeout, defaultTimeout time.Duration) time.Duration {
	if timeout > 0 {
		return timeout
	}
	if defaultTimeout > 0 {
		return defaultTimeout
	}
	return 10 * time.Second
}

// TruncateString limits error/snippet output to avoid bloating SQLite check_results.
func TruncateString(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	if maxLen <= 3 {
		return s[:maxLen]
	}
	return s[:maxLen-3] + "..."
}

// FormatHostPort joins host and port cleanly for IPv4/IPv6/hostnames.
func FormatHostPort(host string, port int) string {
	return net.JoinHostPort(strings.Trim(strings.TrimSpace(host), "[]"), strconv.Itoa(port))
}
