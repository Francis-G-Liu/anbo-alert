package clash

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

func isMetadataIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	if ip.IsLinkLocalUnicast() {
		return true
	}
	if meta, err := netip.ParseAddr("169.254.169.254"); err == nil && ip == meta {
		return true
	}
	return false
}

func checkAddrPolicy(ip netip.Addr, allowPrivateIPs, blockMetadataIPs bool) error {
	ip = ip.Unmap()
	if blockMetadataIPs && isMetadataIP(ip) {
		return errors.New("target link-local/metadata address is blocked by policy")
	}
	if !allowPrivateIPs && (ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()) {
		return errors.New("target private/loopback address is blocked by policy")
	}
	return nil
}

// ValidateTargetHost checks host against SSRF rules (metadata IP and optional private IP blocking).
// Kept self-contained in package clash to avoid an import cycle with internal/probe.
func ValidateTargetHost(ctx context.Context, host string, allowPrivateIPs, blockMetadataIPs bool) error {
	host = strings.TrimSpace(host)
	if host == "" {
		return errors.New("host is required")
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")

	if addr, err := netip.ParseAddr(host); err == nil {
		return checkAddrPolicy(addr, allowPrivateIPs, blockMetadataIPs)
	}
	if ctx == nil {
		return nil
	}
	resolveCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(resolveCtx, "ip", host)
	if err != nil {
		// Let the actual transport dial report DNS resolution failure cleanly.
		return nil
	}
	for _, ip := range ips {
		if err := checkAddrPolicy(ip, allowPrivateIPs, blockMetadataIPs); err != nil {
			return fmt.Errorf("resolved %s -> %s: %w", host, ip, err)
		}
	}
	return nil
}

// validateHTTPURL checks that rawURL is an http/https URL with a host.
// When checkLiteralIP is true, literal IP hosts are checked against SSRF policy
// without doing local DNS lookups (useful for URLs resolved remotely by a proxy).
func validateHTTPURL(rawURL string, allowPrivateIPs, blockMetadataIPs, checkLiteralIP bool) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, fmt.Errorf("invalid url: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, errors.New("url scheme must be http or https")
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return nil, errors.New("url host is required")
	}
	if checkLiteralIP {
		if addr, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
			if err := checkAddrPolicy(addr, allowPrivateIPs, blockMetadataIPs); err != nil {
				return nil, err
			}
		}
	}
	return u, nil
}

func matchStatusCodes(code int, spec string) bool {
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
