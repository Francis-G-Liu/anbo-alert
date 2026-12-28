package events

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"anbo-alert/internal/domain"
)

func TestHubPublishAndFanOut(t *testing.T) {
	hub := NewHub(10)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ch1, unsub1 := hub.Subscribe(ctx, 0, nil)
	defer unsub1()
	ch2, unsub2 := hub.Subscribe(ctx, 0, nil)
	defer unsub2()

	if got := hub.SubscriberCount(); got != 2 {
		t.Fatalf("SubscriberCount() = %d, want 2", got)
	}

	payload := map[string]any{"monitor_id": "m1", "status": "up"}
	hub.Publish(domain.SSEEvent{
		Type:      "monitor.checked",
		OwnerID:   "u1",
		MonitorID: "m1",
		Payload:   payload,
	})
	// Mutating caller payload after Publish must not mutate emitted event.
	payload["status"] = "mutated"

	for i, ch := range []<-chan domain.SSEEvent{ch1, ch2} {
		select {
		case ev := <-ch:
			if ev.ID != 1 {
				t.Fatalf("sub %d: ev.ID = %d, want 1", i, ev.ID)
			}
			if ev.Timestamp.IsZero() {
				t.Fatalf("sub %d: expected non-zero timestamp", i)
			}
			if ev.Payload["status"] != "up" {
				t.Fatalf("sub %d: payload mutated to %v", i, ev.Payload["status"])
			}
		case <-time.After(time.Second):
			t.Fatalf("sub %d: timed out waiting for event", i)
		}
	}

	// Idempotent unsubscribe.
	unsub1()
	unsub1()
	if got := hub.SubscriberCount(); got != 1 {
		t.Fatalf("SubscriberCount() after unsub1 = %d, want 1", got)
	}
}

func TestHubSinceIDReplayAndRingWrap(t *testing.T) {
	hub := NewHub(5)
	for i := 1; i <= 8; i++ {
		hub.Publish(domain.SSEEvent{
			Type:      "monitor.checked",
			MonitorID: "m1",
			Payload:   map[string]any{"seq": i},
		})
	}
	if got := hub.LastID(); got != 8 {
		t.Fatalf("LastID() = %d, want 8", got)
	}

	// Ring holds IDs 4..8. Asking sinceID=2 replays 4..8 in ascending order.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch, unsub := hub.Subscribe(ctx, 2, nil)
	defer unsub()

	want := []int64{4, 5, 6, 7, 8}
	for _, wantID := range want {
		select {
		case ev := <-ch:
			if ev.ID != wantID {
				t.Fatalf("replayed ID = %d, want %d", ev.ID, wantID)
			}
		case <-time.After(time.Second):
			t.Fatalf("timed out waiting for replayed ID %d", wantID)
		}
	}

	// Live event continues monotonically at ID 9.
	hub.Publish(domain.SSEEvent{Type: "monitor.checked", MonitorID: "m1"})
	select {
	case ev := <-ch:
		if ev.ID != 9 {
			t.Fatalf("live ID = %d, want 9", ev.ID)
		}
	case <-time.After(time.Second):
		t.Fatalf("timed out waiting for live ID 9")
	}

	// sinceID=6 replays only 7, 8, 9.
	ch2, unsub2 := hub.Subscribe(ctx, 6, nil)
	defer unsub2()
	for _, wantID := range []int64{7, 8, 9} {
		select {
		case ev := <-ch2:
			if ev.ID != wantID {
				t.Fatalf("ch2 replayed ID = %d, want %d", ev.ID, wantID)
			}
		case <-time.After(time.Second):
			t.Fatalf("ch2 timed out waiting for ID %d", wantID)
		}
	}
}

func TestHubFilterIsolation(t *testing.T) {
	hub := NewHub(20)
	hub.Publish(domain.SSEEvent{Type: "monitor.checked", OwnerID: "alice", MonitorID: "m-alice"})
	hub.Publish(domain.SSEEvent{Type: "monitor.checked", OwnerID: "bob", MonitorID: "m-bob"})
	hub.Publish(domain.SSEEvent{Type: "monitor.checked", OwnerID: "alice", MonitorID: "m-alice-2"})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Filter applied on replay and live events.
	chAlice, unsub := hub.Subscribe(ctx, 1, func(ev domain.SSEEvent) bool {
		return ev.OwnerID == "alice"
	})
	defer unsub()

	hub.Publish(domain.SSEEvent{Type: "monitor.checked", OwnerID: "bob", MonitorID: "m-bob-2"})
	hub.Publish(domain.SSEEvent{Type: "monitor.checked", OwnerID: "alice", MonitorID: "m-alice-3"})

	for _, wantMon := range []string{"m-alice-2", "m-alice-3"} {
		select {
		case ev := <-chAlice:
			if ev.OwnerID != "alice" || ev.MonitorID != wantMon {
				t.Fatalf("got event owner=%q monitor=%q, want alice/%s", ev.OwnerID, ev.MonitorID, wantMon)
			}
		case <-time.After(time.Second):
			t.Fatalf("timed out waiting for %s", wantMon)
		}
	}

	select {
	case unexpected := <-chAlice:
		t.Fatalf("unexpected leaked event: %+v", unexpected)
	default:
	}
}

func TestHubSlowSubscriberNonBlocking(t *testing.T) {
	hub := NewHub(100)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Subscribe and intentionally never read from slowCh.
	slowCh, unsubSlow := hub.Subscribe(ctx, 0, nil)
	defer unsubSlow()

	fastCh, unsubFast := hub.Subscribe(ctx, 0, nil)
	defer unsubFast()

	const total = 200
	var fastReceived atomic.Int64
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range fastCh {
			if fastReceived.Add(1) == total {
				return
			}
		}
	}()

	start := time.Now()
	for i := 0; i < total; i++ {
		hub.Publish(domain.SSEEvent{
			Type:      "monitor.checked",
			MonitorID: "m1",
			Payload:   map[string]any{"i": i},
		})
		if (i+1)%32 == 0 {
			time.Sleep(time.Millisecond)
		}
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("Publish blocked on slow subscriber: took %v", elapsed)
	}

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("fast subscriber only received %d/%d events", fastReceived.Load(), total)
	}

	if hub.DroppedCount() == 0 {
		t.Fatalf("expected dropped events > 0 for slow subscriber")
	}
	if len(slowCh) == 0 {
		t.Fatalf("expected slow subscriber channel to contain buffered events")
	}
}

func TestHubConcurrentPublishAndUnsubscribe(t *testing.T) {
	hub := NewHub(50)
	var wg sync.WaitGroup
	ctx, cancel := context.WithCancel(context.Background())

	for p := 0; p < 4; p++ {
		wg.Add(1)
		go func(pid int) {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				hub.Publish(domain.SSEEvent{
					Type:      "monitor.checked",
					OwnerID:   "u1",
					MonitorID: "m1",
					Payload:   map[string]any{"p": pid, "i": i},
				})
			}
		}(p)
	}

	for s := 0; s < 8; s++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			subCtx, subCancel := context.WithCancel(ctx)
			ch, unsub := hub.Subscribe(subCtx, 1, func(ev domain.SSEEvent) bool {
				return ev.OwnerID == "u1"
			})
			go func() {
				for range ch {
				}
			}()
			time.Sleep(5 * time.Millisecond)
			if s%2 == 0 {
				subCancel()
			} else {
				unsub()
				subCancel()
			}
		}()
	}

	wg.Wait()
	cancel()
	hub.Close()
}

func TestHubCanceledContextAndClose(t *testing.T) {
	hub := NewHub(10)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	ch, unsub := hub.Subscribe(ctx, 0, nil)
	defer unsub()
	if _, ok := <-ch; ok {
		t.Fatalf("expected closed channel for canceled context")
	}

	activeCtx := context.Background()
	ch2, unsub2 := hub.Subscribe(activeCtx, 0, nil)
	defer unsub2()
	hub.Close()
	if _, ok := <-ch2; ok {
		t.Fatalf("expected closed channel after hub.Close()")
	}
	// Post-close Publish must be a safe no-op.
	hub.Publish(domain.SSEEvent{Type: "monitor.checked"})
}
