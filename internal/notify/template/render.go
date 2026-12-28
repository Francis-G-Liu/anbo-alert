package template

import (
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	"anbo-alert/internal/domain"
)

// placeholderRe matches {{key}} placeholders safely without arbitrary template execution.
var placeholderRe = regexp.MustCompile(`\{\{\s*([a-zA-Z0-9_.-]+)\s*\}\}`)

// ContextInput holds typed inputs used to build a template variable map.
type ContextInput struct {
	EventType      domain.AlertEventType
	Group          *domain.Group
	Node           *domain.Node
	Monitor        *domain.Monitor
	Incident       *domain.Incident
	Result         *domain.CheckResult
	PreviousStatus domain.MonitorStatus
	Status         domain.MonitorStatus
	Error          string
	LatencyMS      float64
	StatusCode     int
	DurationSec    int64
	TLSDaysLeft    *int
	DownCount      int
	Timestamp      time.Time
	BaseURL        string
	DeepLinkScheme string
}

// BuildContext populates all supported alert template placeholder variables.
func BuildContext(in ContextInput) map[string]string {
	vars := map[string]string{
		"node.name":       "",
		"node.host":       "",
		"group.name":      "",
		"monitor.name":    "",
		"monitor.type":    "",
		"status":          string(in.Status),
		"previous_status": string(in.PreviousStatus),
		"error":           strings.TrimSpace(in.Error),
		"latency_ms":      "",
		"status_code":     "",
		"duration":        "",
		"tls_days_left":   "",
		"down_count":      strconv.Itoa(in.DownCount),
		"timestamp":       "",
		"incident_id":     "",
		"incident_url":    "",
		"deep_link_url":   "",
		"event_type":      string(in.EventType),
	}

	if in.Group != nil {
		vars["group.name"] = in.Group.Name
	}
	if in.Node != nil {
		vars["node.name"] = in.Node.Name
		vars["node.host"] = in.Node.Host
	}

	latency := in.LatencyMS
	statusCode := in.StatusCode
	tlsDaysLeft := in.TLSDaysLeft
	downCount := in.DownCount

	if in.Monitor != nil {
		vars["monitor.name"] = in.Monitor.Name
		vars["monitor.type"] = string(in.Monitor.Type)
		if vars["status"] == "" {
			vars["status"] = string(in.Monitor.Status)
		}
		if vars["error"] == "" {
			vars["error"] = strings.TrimSpace(in.Monitor.LastError)
		}
		if latency == 0 && in.Monitor.LastLatencyMS > 0 {
			latency = in.Monitor.LastLatencyMS
		}
		if statusCode == 0 && in.Monitor.LastStatusCode > 0 {
			statusCode = in.Monitor.LastStatusCode
		}
		if tlsDaysLeft == nil && in.Monitor.TLSDaysLeft != nil {
			tlsDaysLeft = in.Monitor.TLSDaysLeft
		}
		if downCount == 0 && in.Monitor.ConsecutiveFails > 0 {
			downCount = in.Monitor.ConsecutiveFails
		}
	}

	if in.Result != nil {
		if in.Result.Status != "" {
			vars["status"] = string(in.Result.Status)
		}
		if in.Result.ErrorMsg != "" {
			vars["error"] = strings.TrimSpace(in.Result.ErrorMsg)
		}
		if in.Result.LatencyMS > 0 {
			latency = in.Result.LatencyMS
		}
		if in.Result.StatusCode > 0 {
			statusCode = in.Result.StatusCode
		}
	}

	if latency > 0 {
		vars["latency_ms"] = formatLatency(latency)
	}
	if statusCode > 0 {
		vars["status_code"] = strconv.Itoa(statusCode)
	}
	if tlsDaysLeft != nil {
		vars["tls_days_left"] = strconv.Itoa(*tlsDaysLeft)
	}
	vars["down_count"] = strconv.Itoa(downCount)

	ts := in.Timestamp
	if ts.IsZero() {
		if in.Result != nil && !in.Result.CheckedAt.IsZero() {
			ts = in.Result.CheckedAt
		} else {
			ts = time.Now().UTC()
		}
	}
	vars["timestamp"] = ts.UTC().Format(time.RFC3339)

	durSec := in.DurationSec
	if in.Incident != nil {
		vars["incident_id"] = in.Incident.ID
		if vars["error"] == "" {
			vars["error"] = strings.TrimSpace(in.Incident.LastError)
		}
		if durSec == 0 {
			if in.Incident.DurationSec > 0 {
				durSec = in.Incident.DurationSec
			} else if !in.Incident.StartedAt.IsZero() {
				ref := ts
				if in.Incident.ResolvedAt != nil && !in.Incident.ResolvedAt.IsZero() {
					ref = *in.Incident.ResolvedAt
				}
				if d := int64(ref.Sub(in.Incident.StartedAt).Seconds()); d > 0 {
					durSec = d
				}
			}
		}
	}
	vars["duration"] = FormatDuration(durSec)

	scheme := strings.TrimSpace(in.DeepLinkScheme)
	if scheme == "" {
		scheme = "anboalert://"
	}
	baseURL := strings.TrimRight(strings.TrimSpace(in.BaseURL), "/")

	if in.Incident != nil && in.Incident.ID != "" {
		if baseURL != "" {
			vars["incident_url"] = baseURL + "/incidents/" + in.Incident.ID
		}
		vars["deep_link_url"] = scheme + "incidents/" + in.Incident.ID
	} else if in.Monitor != nil && in.Monitor.ID != "" {
		if baseURL != "" {
			vars["incident_url"] = baseURL + "/monitors/" + in.Monitor.ID
		}
		vars["deep_link_url"] = scheme + "monitors/" + in.Monitor.ID
	}

	return vars
}

// DefaultTemplate returns a sensible built-in AlertTemplate for eventType.
func DefaultTemplate(eventType domain.AlertEventType) domain.AlertTemplate {
	switch eventType {
	case domain.EventDown:
		return domain.AlertTemplate{
			Title:    "[DOWN] {{monitor.name}}",
			Subtitle: "{{node.name}} ({{monitor.type}})",
			Body:     "Status changed from {{previous_status}} to {{status}}. Error: {{error}}. Failed checks: {{down_count}}. At {{timestamp}}.",
			Group:    "{{group.name}}",
			URL:      "{{incident_url}}",
		}
	case domain.EventDegraded:
		return domain.AlertTemplate{
			Title:    "[DEGRADED] {{monitor.name}}",
			Subtitle: "{{node.name}} ({{monitor.type}})",
			Body:     "Latency {{latency_ms}}ms (status {{status}}). {{error}}",
			Group:    "{{group.name}}",
			URL:      "{{incident_url}}",
		}
	case domain.EventTLSExpiring:
		return domain.AlertTemplate{
			Title:    "[TLS EXPIRING] {{monitor.name}}",
			Subtitle: "{{node.name}} ({{tls_days_left}}d left)",
			Body:     "TLS certificate for {{monitor.name}} on {{node.host}} expires in {{tls_days_left}} days.",
			Group:    "{{group.name}}",
			URL:      "{{incident_url}}",
		}
	case domain.EventRecovered:
		return domain.AlertTemplate{
			Title:    "[RECOVERED] {{monitor.name}}",
			Subtitle: "{{node.name}} ({{duration}})",
			Body:     "Monitor recovered from {{previous_status}} to {{status}} after {{duration}}. Latency: {{latency_ms}}ms.",
			Group:    "{{group.name}}",
			URL:      "{{incident_url}}",
		}
	case domain.EventEscalated:
		return domain.AlertTemplate{
			Title:    "[ESCALATED] {{monitor.name}}",
			Subtitle: "{{node.name}} down for {{duration}}",
			Body:     "Incident {{incident_id}} remains unresolved after {{duration}}. Last error: {{error}}.",
			Group:    "{{group.name}}",
			URL:      "{{incident_url}}",
		}
	case domain.EventRepeat:
		return domain.AlertTemplate{
			Title:    "[REMINDER] {{monitor.name}} still {{status}}",
			Subtitle: "{{node.name}} ({{duration}})",
			Body:     "Incident {{incident_id}} has been open for {{duration}}. Last error: {{error}}.",
			Group:    "{{group.name}}",
			URL:      "{{incident_url}}",
		}
	case domain.EventHeartbeatMissed:
		return domain.AlertTemplate{
			Title:    "[HEARTBEAT MISSED] {{monitor.name}}",
			Subtitle: "{{node.name}}",
			Body:     "Heartbeat check-in was missed at {{timestamp}}. {{error}}",
			Group:    "{{group.name}}",
			URL:      "{{incident_url}}",
		}
	case domain.EventTest:
		return domain.AlertTemplate{
			Title:    "Anbo Alert Test",
			Subtitle: "Channel Verification",
			Body:     "Your Bark notification channel is configured correctly. Time: {{timestamp}}.",
			Group:    "Anbo Alert",
		}
	default:
		return domain.AlertTemplate{
			Title:    "[{{event_type}}] {{monitor.name}}",
			Subtitle: "{{node.name}}",
			Body:     "Status: {{status}}. {{error}}",
			Group:    "{{group.name}}",
			URL:      "{{incident_url}}",
		}
	}
}

// MergeTemplate applies non-empty override fields on top of base.
func MergeTemplate(base, override domain.AlertTemplate) domain.AlertTemplate {
	out := base
	if override.Title != "" {
		out.Title = override.Title
	}
	if override.Subtitle != "" {
		out.Subtitle = override.Subtitle
	}
	if override.Body != "" {
		out.Body = override.Body
	}
	if override.Markdown != "" {
		out.Markdown = override.Markdown
	}
	if override.Group != "" {
		out.Group = override.Group
	}
	if override.URL != "" {
		out.URL = override.URL
	}
	if override.Copy != "" {
		out.Copy = override.Copy
	}
	return out
}

// RenderTemplate safely substitutes {{key}} placeholders in every field of tmpl.
func RenderTemplate(tmpl domain.AlertTemplate, vars map[string]string) domain.AlertTemplate {
	return domain.AlertTemplate{
		Title:    RenderString(tmpl.Title, vars),
		Subtitle: RenderString(tmpl.Subtitle, vars),
		Body:     RenderString(tmpl.Body, vars),
		Markdown: RenderString(tmpl.Markdown, vars),
		Group:    RenderString(tmpl.Group, vars),
		URL:      RenderString(tmpl.URL, vars),
		Copy:     RenderString(tmpl.Copy, vars),
	}
}

// RenderString performs strict placeholder substitution without code evaluation.
// Unknown keys are left unchanged so configuration typos remain visible.
func RenderString(input string, vars map[string]string) string {
	if input == "" || len(vars) == 0 {
		return input
	}
	return placeholderRe.ReplaceAllStringFunc(input, func(match string) string {
		parts := placeholderRe.FindStringSubmatch(match)
		if len(parts) != 2 {
			return match
		}
		val, ok := vars[parts[1]]
		if !ok {
			return match
		}
		return val
	})
}

// FormatDuration formats a duration in seconds into a concise human-readable string.
func FormatDuration(sec int64) string {
	if sec <= 0 {
		return "0s"
	}
	days := sec / 86400
	rem := sec % 86400
	hours := rem / 3600
	rem %= 3600
	mins := rem / 60
	secs := rem % 60

	switch {
	case days > 0 && hours > 0:
		return fmt.Sprintf("%dd %dh", days, hours)
	case days > 0:
		return fmt.Sprintf("%dd", days)
	case hours > 0 && mins > 0:
		return fmt.Sprintf("%dh %dm", hours, mins)
	case hours > 0:
		return fmt.Sprintf("%dh", hours)
	case mins > 0 && secs > 0:
		return fmt.Sprintf("%dm %ds", mins, secs)
	case mins > 0:
		return fmt.Sprintf("%dm", mins)
	default:
		return fmt.Sprintf("%ds", secs)
	}
}

func formatLatency(ms float64) string {
	if math.Abs(ms-math.Round(ms)) < 0.05 {
		return strconv.FormatInt(int64(math.Round(ms)), 10)
	}
	return strconv.FormatFloat(ms, 'f', 1, 64)
}
