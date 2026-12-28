package bark

import "anbo-alert/internal/domain"

// SoundInfo describes a built-in Bark notification sound.
type SoundInfo struct {
	Name        string `json:"name"`
	Label       string `json:"label"`
	Description string `json:"description,omitempty"`
}

// OptionInfo describes a generic selectable Bark option for UIs.
type OptionInfo struct {
	Value       string `json:"value"`
	Label       string `json:"label"`
	Description string `json:"description,omitempty"`
}

// EncryptionAlgorithmInfo describes a supported Bark end-to-end encryption algorithm.
type EncryptionAlgorithmInfo struct {
	Name   string `json:"name"`
	Mode   string `json:"mode"`
	KeyLen int    `json:"key_len"`
	IVLen  int    `json:"iv_len"`
	Label  string `json:"label"`
}

// VariableInfo describes a template placeholder supported in alert templates.
type VariableInfo struct {
	Key         string `json:"key"`
	Placeholder string `json:"placeholder"`
	Description string `json:"description"`
	Example     string `json:"example"`
}

// EventTypeInfo describes an alert event type supported by alert rules.
type EventTypeInfo struct {
	Value       domain.AlertEventType `json:"value"`
	Label       string                `json:"label"`
	Description string                `json:"description"`
}

// CatalogData bundles all Bark metadata exposed via /api/v1/bark/catalog.
type CatalogData struct {
	Sounds               []SoundInfo               `json:"sounds"`
	Levels               []OptionInfo              `json:"levels"`
	EncryptionAlgorithms []EncryptionAlgorithmInfo `json:"encryption_algorithms"`
	IVModes              []OptionInfo              `json:"iv_modes"`
	BadgeModes           []OptionInfo              `json:"badge_modes"`
	Actions              []OptionInfo              `json:"actions"`
	TemplateVariables    []VariableInfo            `json:"template_variables"`
	EventTypes           []EventTypeInfo           `json:"event_types"`
}

var builtinSounds = []SoundInfo{
	{Name: "alarm", Label: "Alarm"},
	{Name: "anticipate", Label: "Anticipate"},
	{Name: "bell", Label: "Bell"},
	{Name: "birdsong", Label: "Birdsong"},
	{Name: "bloom", Label: "Bloom"},
	{Name: "calypso", Label: "Calypso"},
	{Name: "chime", Label: "Chime"},
	{Name: "choo", Label: "Choo"},
	{Name: "descent", Label: "Descent"},
	{Name: "electronic", Label: "Electronic"},
	{Name: "fanfare", Label: "Fanfare"},
	{Name: "glass", Label: "Glass"},
	{Name: "gotosleep", Label: "Go to Sleep"},
	{Name: "healthnotification", Label: "Health Notification"},
	{Name: "horn", Label: "Horn"},
	{Name: "ladder", Label: "Ladder"},
	{Name: "minuet", Label: "Minuet"},
	{Name: "multiwayinvitation", Label: "Multiway Invitation"},
	{Name: "newmail", Label: "New Mail"},
	{Name: "newsflash", Label: "News Flash"},
	{Name: "noir", Label: "Noir"},
	{Name: "paymentsuccess", Label: "Payment Success"},
	{Name: "shake", Label: "Shake"},
	{Name: "sherwoodforest", Label: "Sherwood Forest"},
	{Name: "silence", Label: "Silence"},
	{Name: "spell", Label: "Spell"},
	{Name: "suspense", Label: "Suspense"},
	{Name: "telegraph", Label: "Telegraph"},
	{Name: "tiptoes", Label: "Tiptoes"},
	{Name: "typewriters", Label: "Typewriters"},
	{Name: "update", Label: "Update"},
}

var levelOptions = []OptionInfo{
	{
		Value:       "passive",
		Label:       "Passive",
		Description: "Adds the notification to the notification list without lighting up the screen or playing a sound.",
	},
	{
		Value:       "active",
		Label:       "Active",
		Description: "Default level. Lights up the screen and plays the configured sound immediately.",
	},
	{
		Value:       "timeSensitive",
		Label:       "Time Sensitive",
		Description: "Breaks through Focus modes and scheduled summaries when enabled on iOS.",
	},
	{
		Value:       "critical",
		Label:       "Critical",
		Description: "Bypasses silent mode and Do Not Disturb. Supports custom volume (0-10).",
	},
}

var encryptionAlgorithms = []EncryptionAlgorithmInfo{
	{Name: "AES-128-CBC", Mode: "CBC", KeyLen: 16, IVLen: 16, Label: "AES-128-CBC (16-byte key, 16-byte IV)"},
	{Name: "AES-192-CBC", Mode: "CBC", KeyLen: 24, IVLen: 16, Label: "AES-192-CBC (24-byte key, 16-byte IV)"},
	{Name: "AES-256-CBC", Mode: "CBC", KeyLen: 32, IVLen: 16, Label: "AES-256-CBC (32-byte key, 16-byte IV)"},
	{Name: "AES-128-ECB", Mode: "ECB", KeyLen: 16, IVLen: 0, Label: "AES-128-ECB (16-byte key, no IV)"},
	{Name: "AES-192-ECB", Mode: "ECB", KeyLen: 24, IVLen: 0, Label: "AES-192-ECB (24-byte key, no IV)"},
	{Name: "AES-256-ECB", Mode: "ECB", KeyLen: 32, IVLen: 0, Label: "AES-256-ECB (32-byte key, no IV)"},
	{Name: "AES-128-GCM", Mode: "GCM", KeyLen: 16, IVLen: 12, Label: "AES-128-GCM (16-byte key, 12-byte IV, authenticated)"},
	{Name: "AES-192-GCM", Mode: "GCM", KeyLen: 24, IVLen: 12, Label: "AES-192-GCM (24-byte key, 12-byte IV, authenticated)"},
	{Name: "AES-256-GCM", Mode: "GCM", KeyLen: 32, IVLen: 12, Label: "AES-256-GCM (32-byte key, 12-byte IV, authenticated)"},
}

var ivModeOptions = []OptionInfo{
	{
		Value:       "random",
		Label:       "Random IV per push",
		Description: "Generates a cryptographically random alphanumeric IV for each push and sends it in the iv parameter.",
	},
	{
		Value:       "fixed",
		Label:       "Fixed IV",
		Description: "Uses a pre-shared fixed IV configured in both Anbo Alert and the Bark iOS app.",
	},
}

var badgeModeOptions = []OptionInfo{
	{
		Value:       "none",
		Label:       "None",
		Description: "Do not set the app icon badge.",
	},
	{
		Value:       "fixed",
		Label:       "Fixed number",
		Description: "Always send the configured fixed badge count.",
	},
	{
		Value:       "open_incidents",
		Label:       "Open incidents count",
		Description: "Dynamically set the badge to the rule owner's current open incident count.",
	},
}

var actionOptions = []OptionInfo{
	{
		Value:       "",
		Label:       "Default",
		Description: "Tapping the notification opens the notification detail or configured URL.",
	},
	{
		Value:       "none",
		Label:       "None",
		Description: "Suppresses the default popup action when tapping the notification.",
	},
}

var templateVariables = []VariableInfo{
	{Key: "node.name", Placeholder: "{{node.name}}", Description: "Display name of the node/host.", Example: "prod-sg-01"},
	{Key: "node.host", Placeholder: "{{node.host}}", Description: "Hostname or IP address of the node.", Example: "203.0.113.10"},
	{Key: "group.name", Placeholder: "{{group.name}}", Description: "Name of the monitor or node group.", Example: "Production"},
	{Key: "monitor.name", Placeholder: "{{monitor.name}}", Description: "Display name of the monitor.", Example: "API Health"},
	{Key: "monitor.type", Placeholder: "{{monitor.type}}", Description: "Protocol type of the monitor.", Example: "http"},
	{Key: "status", Placeholder: "{{status}}", Description: "Current monitor status.", Example: "down"},
	{Key: "previous_status", Placeholder: "{{previous_status}}", Description: "Previous monitor status before the transition.", Example: "up"},
	{Key: "error", Placeholder: "{{error}}", Description: "Latest probe error message.", Example: "connection refused"},
	{Key: "latency_ms", Placeholder: "{{latency_ms}}", Description: "Latest probe latency in milliseconds.", Example: "142"},
	{Key: "status_code", Placeholder: "{{status_code}}", Description: "Latest protocol or HTTP status code.", Example: "503"},
	{Key: "duration", Placeholder: "{{duration}}", Description: "Human-readable duration of the incident.", Example: "5m 12s"},
	{Key: "tls_days_left", Placeholder: "{{tls_days_left}}", Description: "Remaining days until TLS certificate expiry.", Example: "7"},
	{Key: "down_count", Placeholder: "{{down_count}}", Description: "Number of consecutive failed checks or down monitors.", Example: "3"},
	{Key: "timestamp", Placeholder: "{{timestamp}}", Description: "Event timestamp in RFC3339 format.", Example: "2026-12-28T02:45:00Z"},
	{Key: "incident_id", Placeholder: "{{incident_id}}", Description: "Unique identifier of the incident.", Example: "inc_01J..."},
	{Key: "incident_url", Placeholder: "{{incident_url}}", Description: "Web URL pointing to the incident detail page.", Example: "https://alert.example.com/incidents/inc_01J"},
	{Key: "deep_link_url", Placeholder: "{{deep_link_url}}", Description: "iOS deep link URL for the future Anbo Alert app.", Example: "anboalert://incidents/inc_01J"},
	{Key: "event_type", Placeholder: "{{event_type}}", Description: "Alert event type code.", Example: "DOWN"},
}

var eventTypeInfos = []EventTypeInfo{
	{
		Value:       domain.EventDown,
		Label:       "Down",
		Description: "Monitor transitioned to down after exceeding max retries.",
	},
	{
		Value:       domain.EventDegraded,
		Label:       "Degraded",
		Description: "Monitor is reachable but exceeded latency or degraded thresholds.",
	},
	{
		Value:       domain.EventTLSExpiring,
		Label:       "TLS Expiring",
		Description: "Monitor TLS certificate is approaching expiration.",
	},
	{
		Value:       domain.EventRecovered,
		Label:       "Recovered",
		Description: "Monitor recovered to healthy state and the incident was resolved.",
	},
	{
		Value:       domain.EventEscalated,
		Label:       "Escalated",
		Description: "Open incident remained unresolved beyond the rule's escalation delay.",
	},
	{
		Value:       domain.EventRepeat,
		Label:       "Repeat Reminder",
		Description: "Periodic reminder for an unresolved, unacknowledged incident.",
	},
	{
		Value:       domain.EventHeartbeatMissed,
		Label:       "Heartbeat Missed",
		Description: "Push heartbeat monitor did not check in within its interval plus grace period.",
	},
	{
		Value:       domain.EventTest,
		Label:       "Test",
		Description: "Manual test push used to verify channel connectivity and encryption.",
	},
}

// Catalog returns a fresh copy of complete Bark metadata for WebUI and mobile clients.
func Catalog() CatalogData {
	return CatalogData{
		Sounds:               append([]SoundInfo(nil), builtinSounds...),
		Levels:               append([]OptionInfo(nil), levelOptions...),
		EncryptionAlgorithms: append([]EncryptionAlgorithmInfo(nil), encryptionAlgorithms...),
		IVModes:              append([]OptionInfo(nil), ivModeOptions...),
		BadgeModes:           append([]OptionInfo(nil), badgeModeOptions...),
		Actions:              append([]OptionInfo(nil), actionOptions...),
		TemplateVariables:    append([]VariableInfo(nil), templateVariables...),
		EventTypes:           append([]EventTypeInfo(nil), eventTypeInfos...),
	}
}

// IsValidSound reports whether name is a known built-in Bark sound.
func IsValidSound(name string) bool {
	for _, s := range builtinSounds {
		if s.Name == name {
			return true
		}
	}
	return false
}

// IsValidLevel reports whether level is a recognized Bark interruption level.
func IsValidLevel(level string) bool {
	for _, l := range levelOptions {
		if l.Value == level {
			return true
		}
	}
	return false
}
