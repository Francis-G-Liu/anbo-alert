package template

import (
	"strings"
	"testing"
	"time"

	"anbo-alert/internal/domain"
)

func TestBuildContextAndRenderAllVariables(t *testing.T) {
	days := 7
	ts := time.Date(2026, 12, 28, 2, 45, 0, 0, time.UTC)
	started := ts.Add(-312 * time.Second) // 5m 12s

	vars := BuildContext(ContextInput{
		EventType: domain.EventDown,
		Group:     &domain.Group{ID: "grp-1", Name: "Production"},
		Node:      &domain.Node{ID: "node-1", Name: "sg-01", Host: "203.0.113.10"},
		Monitor: &domain.Monitor{
			ID:               "mon-1",
			Name:             "API Health",
			Type:             domain.TypeHTTP,
			Status:           domain.StatusDown,
			ConsecutiveFails: 3,
		},
		Incident: &domain.Incident{
			ID:        "inc-1",
			StartedAt: started,
		},
		Result: &domain.CheckResult{
			Status:     domain.StatusDown,
			LatencyMS:  142.4,
			StatusCode: 503,
			ErrorMsg:   "service unavailable",
			CheckedAt:  ts,
		},
		PreviousStatus: domain.StatusUp,
		TLSDaysLeft:    &days,
		BaseURL:        "https://alert.example.com/",
		DeepLinkScheme: "anboalert://",
		Timestamp:      ts,
	})

	checks := map[string]string{
		"node.name":       "sg-01",
		"node.host":       "203.0.113.10",
		"group.name":      "Production",
		"monitor.name":    "API Health",
		"monitor.type":    "http",
		"status":          "down",
		"previous_status": "up",
		"error":           "service unavailable",
		"latency_ms":      "142.4",
		"status_code":     "503",
		"duration":        "5m 12s",
		"tls_days_left":   "7",
		"down_count":      "3",
		"timestamp":       "2026-12-28T02:45:00Z",
		"incident_id":     "inc-1",
		"incident_url":    "https://alert.example.com/incidents/inc-1",
		"deep_link_url":   "anboalert://incidents/inc-1",
		"event_type":      "DOWN",
	}
	for k, want := range checks {
		if vars[k] != want {
			t.Errorf("var %q = %q, want %q", k, vars[k], want)
		}
	}

	tmpl := MergeTemplate(DefaultTemplate(domain.EventDown), domain.AlertTemplate{
		Title:    "[{{event_type}}] {{ node.name }} / {{monitor.name}}",
		Markdown: "Code {{status_code}}, unknown {{missing.var}}, app {{deep_link_url}}",
	})
	rendered := RenderTemplate(tmpl, vars)
	if rendered.Title != "[DOWN] sg-01 / API Health" {
		t.Fatalf("unexpected title: %q", rendered.Title)
	}
	if rendered.Markdown != "Code 503, unknown {{missing.var}}, app anboalert://incidents/inc-1" {
		t.Fatalf("unexpected markdown: %q", rendered.Markdown)
	}
	if !strings.Contains(rendered.Body, "service unavailable") {
		t.Fatalf("expected error in body: %q", rendered.Body)
	}
}

func TestDefaultTemplatesAllEvents(t *testing.T) {
	events := []domain.AlertEventType{
		domain.EventDown,
		domain.EventDegraded,
		domain.EventTLSExpiring,
		domain.EventRecovered,
		domain.EventEscalated,
		domain.EventRepeat,
		domain.EventHeartbeatMissed,
		domain.EventTest,
	}
	for _, ev := range events {
		tmpl := DefaultTemplate(ev)
		if tmpl.Title == "" || tmpl.Body == "" {
			t.Errorf("event %s returned empty title/body template: %+v", ev, tmpl)
		}
	}
}

func TestFormatDuration(t *testing.T) {
	cases := map[int64]string{
		0:      "0s",
		-5:     "0s",
		45:     "45s",
		120:    "2m",
		312:    "5m 12s",
		3600:   "1h",
		3720:   "1h 2m",
		86400:  "1d",
		90000:  "1d 1h",
	}
	for sec, want := range cases {
		if got := FormatDuration(sec); got != want {
			t.Errorf("FormatDuration(%d) = %q, want %q", sec, got, want)
		}
	}
}

func TestRenderNoCodeExecution(t *testing.T) {
	// Ensure Go template syntax / method calls are NOT evaluated.
	input := "{{.Secret}} {{printf \"x\"}} {{monitor.name}}"
	got := RenderString(input, map[string]string{"monitor.name": "web"})
	want := "{{.Secret}} {{printf \"x\"}} web"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}
