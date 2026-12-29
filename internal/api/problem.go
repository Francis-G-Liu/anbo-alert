package api

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"anbo-alert/internal/crypto"
	"anbo-alert/internal/domain"
)

// Problem represents an RFC 9457 Problem Details error response.
type Problem struct {
	Type     string `json:"type"`
	Title    string `json:"title"`
	Status   int    `json:"status"`
	Detail   string `json:"detail,omitempty"`
	Code     string `json:"code,omitempty"`
	Instance string `json:"instance,omitempty"`
}

// WriteJSON writes a JSON response with status code.
func WriteJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

// WriteProblem writes an RFC 9457 error response.
func WriteProblem(w http.ResponseWriter, r *http.Request, status int, code, title, detail string) {
	w.Header().Set("Content-Type", "application/problem+json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(Problem{
		Type:     "about:blank",
		Title:    title,
		Status:   status,
		Detail:   detail,
		Code:     code,
		Instance: r.URL.Path,
	})
}

// WriteDomainError maps domain sentinel errors to clean HTTP status codes & RFC 9457 payloads.
func WriteDomainError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, domain.ErrInvalidInput):
		WriteProblem(w, r, http.StatusBadRequest, "invalid_input", "Invalid Request", err.Error())
	case errors.Is(err, domain.ErrUnauthorized):
		WriteProblem(w, r, http.StatusUnauthorized, "unauthorized", "Unauthorized", err.Error())
	case errors.Is(err, domain.ErrForbidden):
		WriteProblem(w, r, http.StatusForbidden, "forbidden", "Forbidden", err.Error())
	case errors.Is(err, domain.ErrNotFound):
		WriteProblem(w, r, http.StatusNotFound, "not_found", "Not Found", err.Error())
	case errors.Is(err, domain.ErrConflict):
		WriteProblem(w, r, http.StatusConflict, "conflict", "Conflict", err.Error())
	case errors.Is(err, domain.ErrQuotaExceeded):
		WriteProblem(w, r, http.StatusForbidden, "quota_exceeded", "Quota Exceeded", err.Error())
	case errors.Is(err, domain.ErrDisabled):
		WriteProblem(w, r, http.StatusForbidden, "disabled", "Disabled", err.Error())
	case errors.Is(err, domain.ErrRateLimited):
		WriteProblem(w, r, http.StatusTooManyRequests, "rate_limited", "Rate Limit Exceeded", err.Error())
	case errors.Is(err, domain.ErrProbeUnavailable):
		WriteProblem(w, r, http.StatusBadRequest, "probe_unavailable", "Probe Unavailable", err.Error())
	case errors.Is(err, domain.ErrPayloadTooLarge):
		WriteProblem(w, r, http.StatusRequestEntityTooLarge, "payload_too_large", "Payload Too Large", err.Error())
	case errors.Is(err, domain.ErrNotImplemented):
		WriteProblem(w, r, http.StatusNotImplemented, "not_implemented", "Not Implemented", err.Error())
	default:
		log.Printf("internal error on %s %s: %v", r.Method, r.URL.Path, err)
		WriteProblem(w, r, http.StatusInternalServerError, "internal_error", "Internal Server Error", "an unexpected internal error occurred")
	}
}

// DecodeJSON decodes a JSON body with a 2MB safety cap.
func DecodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		return errors.New("invalid JSON body: " + err.Error())
	}
	return nil
}

// ParsePagination reads limit/offset query params with sane defaults and bounds.
func ParsePagination(r *http.Request, defaultLimit, maxLimit int) (limit, offset int) {
	limit = defaultLimit
	if v := strings.TrimSpace(r.URL.Query().Get("limit")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			limit = n
		}
	}
	if limit > maxLimit {
		limit = maxLimit
	}
	if v := strings.TrimSpace(r.URL.Query().Get("offset")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			offset = n
		}
	}
	return limit, offset
}

// ClientIP returns the caller IP, honoring X-Forwarded-For / X-Real-IP only from trusted proxy CIDRs (e.g., Tailscale 100.64.0.0/10).
func ClientIP(r *http.Request, trusted []netip.Prefix) string {
	remote := stripPort(r.RemoteAddr)
	if addr, err := netip.ParseAddr(remote); err == nil && isTrusted(addr, trusted) {
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			parts := strings.Split(xff, ",")
			first := strings.TrimSpace(parts[0])
			if _, err := netip.ParseAddr(first); err == nil {
				return first
			}
		}
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			if _, err := netip.ParseAddr(xri); err == nil {
				return xri
			}
		}
	}
	return remote
}

// IsHTTPS returns true if the request is direct TLS or arrived over HTTPS via a trusted proxy (such as Tailscale Serve).
func IsHTTPS(r *http.Request, trusted []netip.Prefix) bool {
	if r.TLS != nil {
		return true
	}
	remote := stripPort(r.RemoteAddr)
	if addr, err := netip.ParseAddr(remote); err == nil && isTrusted(addr, trusted) {
		return strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https")
	}
	return false
}

func isTrusted(addr netip.Addr, prefixes []netip.Prefix) bool {
	addr = addr.Unmap()
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func stripPort(hostPort string) string {
	hostPort = strings.TrimSpace(hostPort)
	if ap, err := netip.ParseAddrPort(hostPort); err == nil {
		return ap.Addr().String()
	}
	return strings.Trim(hostPort, "[]")
}

// sensitiveConfigKeys lists field names masked inside monitor protocol configs returned via API.
var sensitiveConfigKeys = map[string]bool{
	"password":      true,
	"auth_pass":     true,
	"auth_token":    true,
	"v3_auth_pass":  true,
	"v3_priv_pass":  true,
	"community":     true,
	"dsn":           true,
	"uri":           true,
	"token":         true,
	"authorization": true,
	"x-api-key":     true,
	"uuid":          true,
	"private-key":   true,
	"preshared-key": true,
	"short-id":      true,
	"proxy_uri":     true,
	"secret":        true,
	"psk":           true,
	"obfs-password": true,
	"protocol-param": true,
	"obfs-param":    true,
}

// RedactMonitorConfig masks secret fields in a monitor config JSON for safe API responses.
func RedactMonitorConfig(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 {
		return raw
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return raw
	}
	redactMap(obj)
	out, err := json.Marshal(obj)
	if err != nil {
		return raw
	}
	return out
}

func redactMap(m map[string]any) {
	for k, v := range m {
		lk := strings.ToLower(k)
		if sensitiveConfigKeys[lk] {
			if s, ok := v.(string); ok && s != "" {
				m[k] = crypto.MaskSecret(s)
			}
			continue
		}
		if lk == "headers" {
			if hm, ok := v.(map[string]any); ok {
				for hk, hv := range hm {
					lhk := strings.ToLower(hk)
					if lhk == "authorization" || lhk == "x-api-key" || lhk == "cookie" || strings.Contains(lhk, "token") || strings.Contains(lhk, "secret") {
						if s, ok := hv.(string); ok && s != "" {
							hm[hk] = crypto.MaskSecret(s)
						}
					}
				}
			}
			continue
		}
		if nested, ok := v.(map[string]any); ok {
			redactMap(nested)
		}
	}
}

// MergePreservingMaskedSecrets keeps existing stored secrets when an update sends masked values ("****...").
func MergePreservingMaskedSecrets(existing, incoming json.RawMessage) json.RawMessage {
	if len(existing) == 0 || len(incoming) == 0 {
		return incoming
	}
	var oldMap, newMap map[string]any
	if json.Unmarshal(existing, &oldMap) != nil || json.Unmarshal(incoming, &newMap) != nil {
		return incoming
	}
	restoreMasked(oldMap, newMap)
	out, err := json.Marshal(newMap)
	if err != nil {
		return incoming
	}
	return out
}

func restoreMasked(oldMap, newMap map[string]any) {
	for k, nv := range newMap {
		ov, exists := oldMap[k]
		if !exists {
			continue
		}
		if s, ok := nv.(string); ok && strings.HasPrefix(s, "****") {
			if os, ok := ov.(string); ok {
				newMap[k] = os
			}
			continue
		}
		nm, ok1 := nv.(map[string]any)
		om, ok2 := ov.(map[string]any)
		if ok1 && ok2 {
			restoreMasked(om, nm)
		}
	}
}

// PageResponse wraps paginated list responses consistently for WebUI & iPhone App.
type PageResponse[T any] struct {
	Items  []T `json:"items"`
	Total  int `json:"total"`
	Limit  int `json:"limit"`
	Offset int `json:"offset"`
}
