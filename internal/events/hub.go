package events

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"anbo-alert/internal/domain"
)

const (
	// DefaultBufferSize is the default ring buffer capacity for SSE replay.
	DefaultBufferSize = 500
	// defaultSubBufferSize is the default buffered channel size per live subscriber.
	defaultSubBufferSize = 128
)

// FilterFunc decides whether a subscriber is authorized to receive an event.
// Returning false drops the event for that subscriber.
type FilterFunc func(domain.SSEEvent) bool

type subscriber struct {
	ch     chan domain.SSEEvent
	filter FilterFunc

	mu     sync.RWMutex
	closed bool
}

// Hub is a thread-safe SSE event broker with monotonic event IDs, a bounded
// replay ring buffer, per-subscriber RBAC filtering, and non-blocking fan-out.
type Hub struct {
	mu       sync.RWMutex
	nextID   int64
	ring     []domain.SSEEvent
	head     int // next write index in ring
	count    int // valid entries in ring (0..len(ring))
	subs     map[*subscriber]struct{}
	closed   bool
	dropped  atomic.Int64
	subBufSz int
}

// NewHub creates a new event Hub with the given ring buffer size.
// Non-positive bufferSize defaults to DefaultBufferSize (500).
func NewHub(bufferSize int) *Hub {
	if bufferSize <= 0 {
		bufferSize = DefaultBufferSize
	}
	return &Hub{
		ring:     make([]domain.SSEEvent, bufferSize),
		subs:     make(map[*subscriber]struct{}),
		subBufSz: defaultSubBufferSize,
	}
}

// Publish assigns a monotonic ID (if zero) and UTC timestamp (if zero),
// appends the event to the replay ring buffer, and performs non-blocking
// fan-out to all active subscribers. Slow subscribers drop events instead
// of stalling callers.
func (h *Hub) Publish(ev domain.SSEEvent) {
	if ev.Payload != nil {
		ev.Payload = clonePayload(ev.Payload)
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}

	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return
	}
	if ev.ID <= 0 {
		h.nextID++
		ev.ID = h.nextID
	} else if ev.ID > h.nextID {
		h.nextID = ev.ID
	}
	h.appendRingLocked(ev)

	targets := make([]*subscriber, 0, len(h.subs))
	for s := range h.subs {
		targets = append(targets, s)
	}
	h.mu.Unlock()

	for _, s := range targets {
		// Wait on read lock only while a brand-new subscriber finishes its
		// initial replay or an unsubscribing client closes its channel.
		s.mu.RLock()
		if !s.closed && (s.filter == nil || s.filter(ev)) {
			select {
			case s.ch <- ev:
			default:
				h.dropped.Add(1)
			}
		}
		s.mu.RUnlock()
	}
}

// Subscribe registers a subscriber channel filtered by filter (if non-nil).
// When sinceID > 0, all buffered events with ID > sinceID matching filter are
// replayed first in ascending ID order. Call the returned unsubscribe function
// (idempotent) or cancel ctx to release the subscription.
func (h *Hub) Subscribe(ctx context.Context, sinceID int64, filter func(domain.SSEEvent) bool) (<-chan domain.SSEEvent, func()) {
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		ch := make(chan domain.SSEEvent)
		close(ch)
		return ch, func() {}
	}

	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		ch := make(chan domain.SSEEvent)
		close(ch)
		return ch, func() {}
	}

	var missed []domain.SSEEvent
	if sinceID > 0 {
		missed = h.eventsSinceLocked(sinceID)
	}

	bufSize := h.subBufSz
	if needed := len(missed) + 16; needed > bufSize {
		bufSize = needed
	}

	sub := &subscriber{
		ch:     make(chan domain.SSEEvent, bufSize),
		filter: filter,
	}
	// Hold sub.mu before releasing h.mu so any concurrent Publish waits until
	// replay finishes, preserving strict ascending ID order with no gaps.
	sub.mu.Lock()
	h.subs[sub] = struct{}{}
	h.mu.Unlock()

	for _, ev := range missed {
		if sub.filter == nil || sub.filter(ev) {
			select {
			case sub.ch <- ev:
			default:
				h.dropped.Add(1)
			}
		}
	}
	sub.mu.Unlock()

	var once sync.Once
	var stopAfterFunc func() bool

	unsub := func() {
		once.Do(func() {
			if stopAfterFunc != nil {
				stopAfterFunc()
			}
			h.mu.Lock()
			delete(h.subs, sub)
			h.mu.Unlock()

			sub.mu.Lock()
			if !sub.closed {
				sub.closed = true
				close(sub.ch)
			}
			sub.mu.Unlock()
		})
	}

	stopAfterFunc = context.AfterFunc(ctx, unsub)
	return sub.ch, unsub
}

// LastID returns the highest monotonic event ID published so far.
func (h *Hub) LastID() int64 {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.nextID
}

// SubscriberCount returns the current number of active subscribers.
func (h *Hub) SubscriberCount() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.subs)
}

// DroppedCount returns the total number of events dropped due to slow subscribers.
func (h *Hub) DroppedCount() int64 {
	return h.dropped.Load()
}

// Close closes all active subscriber channels and rejects future Publish/Subscribe calls.
func (h *Hub) Close() {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return
	}
	h.closed = true
	subs := make([]*subscriber, 0, len(h.subs))
	for s := range h.subs {
		subs = append(subs, s)
	}
	h.subs = make(map[*subscriber]struct{})
	h.mu.Unlock()

	for _, s := range subs {
		s.mu.Lock()
		if !s.closed {
			s.closed = true
			close(s.ch)
		}
		s.mu.Unlock()
	}
}

func (h *Hub) appendRingLocked(ev domain.SSEEvent) {
	h.ring[h.head] = ev
	h.head = (h.head + 1) % len(h.ring)
	if h.count < len(h.ring) {
		h.count++
	}
}

func (h *Hub) eventsSinceLocked(sinceID int64) []domain.SSEEvent {
	if h.count == 0 {
		return nil
	}
	capLen := len(h.ring)
	start := (h.head - h.count + capLen) % capLen
	var out []domain.SSEEvent
	for i := 0; i < h.count; i++ {
		ev := h.ring[(start+i)%capLen]
		if ev.ID > sinceID {
			out = append(out, ev)
		}
	}
	return out
}

func clonePayload(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}
