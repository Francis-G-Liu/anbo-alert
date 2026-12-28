package notify

import (
	"context"

	"anbo-alert/internal/domain"
)

// Message is a normalized alert notification ready for delivery by a Notifier.
type Message struct {
	EventType     domain.AlertEventType
	Title         string
	Subtitle      string
	Body          string
	Markdown      string
	Group         string
	URL           string
	Copy          string
	BarkMessageID string
	Badge         *int
	Overrides     domain.BarkDefaults
	Delete        bool // if true, recalls/deletes the notification identified by BarkMessageID
}

// DeliveryResult describes the outcome of sending a Message to a channel.
type DeliveryResult struct {
	HTTPStatus     int
	ResponseBody   string
	ErrorMsg       string
	Encrypted      bool
	Retryable      bool
	RequestSummary []byte // masked JSON summary safe to persist & show in UI
}

// Notifier abstracts push notification providers (Bark first-class, extensible later).
type Notifier interface {
	Send(ctx context.Context, ch *domain.BarkChannel, msg Message) DeliveryResult
}
