package traffic

import (
	"encoding/json"
	"net/netip"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func TestHistorySnapshotWrapAndDailyKeyStability(t *testing.T) {
	e := &Engine{}
	admin := state.Identity{Roles: map[string]string{"lab": "admin"}}
	operator := state.Identity{Roles: map[string]string{"lab": "operator"}}
	viewer := state.Identity{Roles: map[string]string{"lab": "viewer"}}

	// Zero-value Engine returns a non-nil empty slice that marshals as [].
	empty := e.Events(admin, "")
	if empty.Events == nil || len(empty.Events) != 0 || !empty.Reset {
		t.Fatalf("unexpected empty window: %+v", empty)
	}
	raw, err := json.Marshal(empty)
	if err != nil || string(raw) == "" {
		t.Fatalf("marshal empty window failed: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal empty window failed: %v", err)
	}
	if _, ok := decoded["events"].([]any); !ok {
		t.Fatalf("expected JSON array for empty events, got %s", raw)
	}

	day1 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	day2 := day1.Add(24 * time.Hour)
	ip4 := netip.MustParseAddr("192.0.2.10")
	ip6 := netip.MustParseAddr("2001:db8::42")

	// Record events across two UTC days plus an invalid IP and an IPv6 address.
	e.history.record(Event{Environment: "lab", App: "app", Action: "allowed", Reason: "ok"}, ip4, day1)
	e.history.record(Event{Environment: "lab", App: "app", Action: "allowed", Reason: "ok"}, ip4, day1.Add(time.Minute))
	e.history.record(Event{Environment: "lab", App: "app", Action: "blocked", Reason: "invalid-ip"}, netip.Addr{}, day1.Add(2*time.Minute))
	e.history.record(Event{Environment: "lab", App: "app", Action: "detected", Reason: "v6"}, ip6, day2)
	e.history.record(Event{Environment: "lab", App: "app", Action: "allowed", Reason: "ok"}, ip4, day2.Add(time.Minute))

	adminView := e.Events(admin, "")
	if len(adminView.Events) != 5 {
		t.Fatalf("got %d events, want 5", len(adminView.Events))
	}
	for i, ev := range adminView.Events {
		if ev.ID != uint64(i+1) {
			t.Fatalf("event %d has ID %d, want %d", i, ev.ID, i+1)
		}
	}
	// Same IP on same UTC day must produce identical Client token.
	if adminView.Events[0].Client == "" || adminView.Events[0].Client != adminView.Events[1].Client {
		t.Fatalf("same-day client tokens differed: %q vs %q", adminView.Events[0].Client, adminView.Events[1].Client)
	}
	// Day 1 event must keep its day 1 Client token even when read after day 2 key rotation.
	if adminView.Events[4].Client == "" || adminView.Events[4].Client == adminView.Events[0].Client {
		t.Fatalf("day 2 client token did not rotate: day1=%q day2=%q", adminView.Events[0].Client, adminView.Events[4].Client)
	}
	// Invalid IP has empty Address and Client.
	if adminView.Events[2].Address != "" || adminView.Events[2].Client != "" {
		t.Fatalf("invalid IP should have empty Address/Client, got %+v", adminView.Events[2])
	}
	// Admin sees formatted IPv4 and IPv6 addresses.
	if adminView.Events[0].Address != ip4.String() || adminView.Events[3].Address != ip6.String() || adminView.Events[3].Client == "" {
		t.Fatalf("unexpected admin IP formatting: v4=%+v v6=%+v", adminView.Events[0], adminView.Events[3])
	}

	// Operator receives Client tokens but no raw IP addresses.
	opView := e.Events(operator, "")
	if len(opView.Events) != 5 {
		t.Fatalf("operator got %d events, want 5", len(opView.Events))
	}
	for i, ev := range opView.Events {
		if ev.Address != "" {
			t.Fatalf("operator event %d leaked address %q", i, ev.Address)
		}
		if ev.Client != adminView.Events[i].Client {
			t.Fatalf("operator event %d client mismatch: %q vs %q", i, ev.Client, adminView.Events[i].Client)
		}
	}

	// Viewer receives counts only and a non-nil empty Events slice.
	viewerView := e.Events(viewer, "")
	if viewerView.Events == nil || len(viewerView.Events) != 0 {
		t.Fatalf("viewer should get non-nil empty events, got %+v", viewerView.Events)
	}
	if viewerView.Counts["allowed"] != 3 || viewerView.Counts["blocked"] != 1 || viewerView.Counts["detected"] != 1 {
		t.Fatalf("unexpected viewer counts: %+v", viewerView.Counts)
	}

	// Wrap the ring buffer past capacity and verify chronological ordering.
	for i := range capacity + 137 {
		e.history.record(Event{Environment: "lab", App: "app", Action: "allowed", Reason: "wrap"}, ip4, day2.Add(time.Duration(i)*time.Millisecond))
	}
	wrapped := e.Events(admin, "")
	if len(wrapped.Events) != capacity {
		t.Fatalf("wrapped window length = %d, want %d", len(wrapped.Events), capacity)
	}
	wantFirstID := uint64(5 + 137 + 1)
	for i, ev := range wrapped.Events {
		wantID := wantFirstID + uint64(i)
		if ev.ID != wantID {
			t.Fatalf("wrapped event %d has ID %d, want %d", i, ev.ID, wantID)
		}
		if ev.Address != ip4.String() || ev.Client != adminView.Events[4].Client {
			t.Fatalf("wrapped event %d has unexpected address/client: %q/%q", i, ev.Address, ev.Client)
		}
	}
}

func TestHistoryRecordConcurrentWithEventsPoll(t *testing.T) {
	db, err := state.Open(filepath.Join(t.TempDir(), "state"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	e, err := New(db)
	if err != nil {
		t.Fatal(err)
	}

	ip := netip.MustParseAddr("198.51.100.7")
	now := time.Now()
	for range capacity {
		e.history.record(Event{Environment: "lab", App: "app", Action: "detected", Reason: "waf", Score: 5, Threshold: 5}, ip, now)
	}

	admin := state.Identity{Roles: map[string]string{"lab": "admin"}}
	operator := state.Identity{Roles: map[string]string{"lab": "operator"}}
	stop := make(chan struct{})
	var writes atomic.Int64
	var polls atomic.Int64
	var wg sync.WaitGroup

	// Concurrent writers hammering history.record across multiple goroutines.
	for g := range 4 {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			ev := Event{Environment: "lab", App: "app", Action: "detected", Reason: "waf", Score: 5, Threshold: 5}
			ts := now.Add(time.Duration(worker) * 24 * time.Hour)
			for {
				select {
				case <-stop:
					return
				default:
					e.history.record(ev, ip, ts)
					writes.Add(1)
				}
			}
		}(g)
	}

	// Concurrent readers calling Events, Analytics, and SecuritySignals on a full ring.
	wg.Add(1)
	go func() {
		defer wg.Done()
		cursor := ""
		for {
			select {
			case <-stop:
				return
			default:
				w := e.Events(admin, cursor)
				for i := 1; i < len(w.Events); i++ {
					if w.Events[i].ID <= w.Events[i-1].ID {
						t.Errorf("non-monotonic event IDs: %d <= %d", w.Events[i].ID, w.Events[i-1].ID)
						return
					}
				}
				if len(w.Events) > 0 && (w.Events[0].Address != ip.String() || w.Events[0].Client == "") {
					t.Errorf("missing admin address/client: %+v", w.Events[0])
					return
				}
				cursor = w.Cursor
				_ = e.Events(operator, "")
				_ = e.Analytics(operator, "lab", now)
				_, _ = e.SecuritySignals(now)
				polls.Add(1)
			}
		}
	}()

	time.Sleep(150 * time.Millisecond)
	close(stop)
	wg.Wait()

	if writes.Load() == 0 || polls.Load() == 0 {
		t.Fatalf("expected concurrent progress, got writes=%d polls=%d", writes.Load(), polls.Load())
	}
}

func BenchmarkHistoryRecordSerial(b *testing.B) {
	e := &Engine{}
	ip := netip.MustParseAddr("192.0.2.1")
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	ev := Event{Environment: "lab", App: "site", Action: "allowed", Reason: "allowed"}
	e.history.record(ev, ip, now)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		e.history.record(ev, ip, now)
	}
}

func BenchmarkHistoryRecordParallel(b *testing.B) {
	e := &Engine{}
	ip := netip.MustParseAddr("192.0.2.1")
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	ev := Event{Environment: "lab", App: "site", Action: "allowed", Reason: "allowed"}
	e.history.record(ev, ip, now)
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			e.history.record(ev, ip, now)
		}
	})
}

func BenchmarkEngineEventsFullRing(b *testing.B) {
	e := &Engine{}
	ip := netip.MustParseAddr("192.0.2.1")
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	ev := Event{Environment: "lab", App: "site", Action: "allowed", Reason: "allowed"}
	for range capacity {
		e.history.record(ev, ip, now)
	}
	admin := state.Identity{Roles: map[string]string{"lab": "admin"}}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		w := e.Events(admin, "")
		if len(w.Events) != capacity {
			b.Fatalf("got %d events", len(w.Events))
		}
	}
}

func BenchmarkHistoryRecordParallelWithEventsPoll(b *testing.B) {
	e := &Engine{}
	ip := netip.MustParseAddr("192.0.2.1")
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	ev := Event{Environment: "lab", App: "site", Action: "allowed", Reason: "allowed"}
	for range capacity {
		e.history.record(ev, ip, now)
	}
	admin := state.Identity{Roles: map[string]string{"lab": "admin"}}
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
				_ = e.Events(admin, "")
			}
		}
	}()
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			e.history.record(ev, ip, now)
		}
	})
	b.StopTimer()
	close(stop)
	<-done
}
