package hosting

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func installIdentifyHook(tb testing.TB, fn func(int) (state.Process, error)) {
	tb.Helper()
	identifyHook.Store(&fn)
	tb.Cleanup(func() {
		identifyHook.Store(nil)
	})
}

func startProxyFixture(tb testing.TB) (*state.Store, string, *Host, string, state.Process) {
	tb.Helper()
	dir := filepath.Join(tb.TempDir(), "data")
	db, err := state.Open(dir, "")
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() {
		if db != nil {
			db.Close()
		}
	})
	envKey := ""
	for i := 0; ; i++ {
		key := "bench" + strconv.Itoa(i)
		env, err := db.CreateEnvironment("tester", key, key)
		if err != nil {
			tb.Fatal(err)
		}
		l, e := net.Listen("tcp4", target(env.Port))
		if e == nil {
			l.Close()
			envKey = key
			break
		}
	}
	h, err := New(db, "example.test")
	if err != nil {
		tb.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		tb.Fatal(err)
	}
	cfg := state.Config{
		Kind:     "process",
		Path:     exe,
		Args:     []string{"-test.run=^TestHTTPFixture$", "--", "fixture"},
		Health:   "/ready",
		Parallel: true,
		Variables: map[string]string{
			"APP_MODE": "test=enabled",
		},
	}
	if err = h.Configure("tester", envKey, "api", cfg, true); err != nil {
		tb.Fatal(err)
	}
	deliver := true
	if err = h.SetSecret("tester", envKey, "api", "APP_FILE", "test content", false, &deliver); err != nil {
		tb.Fatal(err)
	}
	if err = h.Change("tester", envKey, "api", "start"); err != nil {
		tb.Fatal(err)
	}
	apps, err := db.Applications(envKey)
	if err != nil || len(apps) != 1 {
		tb.Fatalf("applications: %v %v", apps, err)
	}
	p := apps[0].Process
	tb.Cleanup(func() {
		if alive(p) {
			_ = terminate(p)
		}
	})
	return db, dir, h, envKey, p
}

func TestProxySpawnedZeroIdentifyCalls(t *testing.T) {
	_, _, h, envKey, p := startProxyFixture(t)

	var calls atomic.Int64
	installIdentifyHook(t, func(pid int) (state.Process, error) {
		calls.Add(1)
		return identifyOS(pid)
	})

	for i := 0; i < 100; i++ {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "http://example.test/"+envKey+"/api/ping", nil))
		if w.Code != http.StatusOK {
			t.Fatalf("request %d: status=%d body=%q", i, w.Code, w.Body.String())
		}
		want := fmt.Sprintf("%d /ping /%s/api", p.PID, envKey)
		if w.Body.String() != want {
			t.Fatalf("request %d: got %q want %q", i, w.Body.String(), want)
		}
	}
	if got := calls.Load(); got != 0 {
		t.Fatalf("expected 0 identify calls for 100 spawned proxy requests, got %d", got)
	}
}

func TestProxyAdoptedSingleflightAndTTL(t *testing.T) {
	db, dir, _, envKey, p := startProxyFixture(t)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db2, err := state.Open(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer db2.Close()

	h, err := New(db2, "example.test")
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	now := time.Now()
	h.liveness.now = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	var calls atomic.Int64
	installIdentifyHook(t, func(pid int) (state.Process, error) {
		calls.Add(1)
		time.Sleep(25 * time.Millisecond)
		return identifyOS(pid)
	})

	runConcurrent := func(n int) {
		t.Helper()
		var wg sync.WaitGroup
		errs := make(chan error, n)
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				w := httptest.NewRecorder()
				h.ServeHTTP(w, httptest.NewRequest("GET", "http://example.test/"+envKey+"/api/hello", nil))
				if w.Code != http.StatusOK {
					errs <- fmt.Errorf("status %d: %s", w.Code, w.Body.String())
				}
			}()
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatal(err)
		}
	}

	// First concurrent burst should coalesce into exactly 1 identify call.
	runConcurrent(20)
	if got := calls.Load(); got != 1 {
		t.Fatalf("expected 1 coalesced identify call for adopted process, got %d", got)
	}

	// Requests within the 1s TTL should hit cache with 0 additional identify calls.
	advance(500 * time.Millisecond)
	runConcurrent(20)
	if got := calls.Load(); got != 1 {
		t.Fatalf("expected cached adopted liveness within TTL, got %d identify calls", got)
	}

	// Advancing past TTL triggers one coalesced refresh.
	advance(600 * time.Millisecond)
	runConcurrent(20)
	if got := calls.Load(); got != 2 {
		t.Fatalf("expected 2 identify calls after TTL expiry, got %d", got)
	}

	// Supervision tick refreshes the adopted liveness cache so subsequent
	// proxy requests within TTL make zero additional identify calls.
	advance(2 * time.Second)
	h.supervise(t.Context(), h.liveness.currentTime())
	callsAfterSupervise := calls.Load()
	runConcurrent(10)
	if got := calls.Load(); got != callsAfterSupervise {
		t.Fatalf("expected supervise to refresh adopted cache; identify calls grew from %d to %d", callsAfterSupervise, got)
	}

	// Double-check process is still the adopted one.
	if !alive(p) {
		t.Fatal("adopted process unexpectedly exited")
	}
}

func TestProxyKilledAndForgedProcessReturns503(t *testing.T) {
	t.Run("spawned_killed", func(t *testing.T) {
		_, _, h, envKey, p := startProxyFixture(t)
		if err := terminate(p); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(3 * time.Second)
		for h.liveness.alive(p) && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}

		var calls atomic.Int64
		installIdentifyHook(t, func(pid int) (state.Process, error) {
			calls.Add(1)
			return identifyOS(pid)
		})

		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "http://example.test/"+envKey+"/api/ping", nil))
		if w.Code != http.StatusServiceUnavailable {
			t.Fatalf("expected 503 after killing spawned process, got %d", w.Code)
		}
		if got := calls.Load(); got != 0 {
			t.Fatalf("expected 0 identify calls for reaped spawned process, got %d", got)
		}
	})

	t.Run("adopted_killed_invalidates_cache", func(t *testing.T) {
		db, dir, _, envKey, p := startProxyFixture(t)
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
		db2, err := state.Open(dir, "")
		if err != nil {
			t.Fatal(err)
		}
		defer db2.Close()

		h, err := New(db2, "example.test")
		if err != nil {
			t.Fatal(err)
		}

		// Populate adopted cache with alive=true (1s TTL).
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "http://example.test/"+envKey+"/api/ping", nil))
		if w.Code != http.StatusOK {
			t.Fatalf("expected initial 200, got %d", w.Code)
		}

		// Kill adopted process while cache entry is still fresh.
		if err := terminate(p); err != nil {
			t.Fatal(err)
		}

		// Proxy transport dial fails -> ErrorHandler invalidates cache and checks alive -> 503.
		w = httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "http://example.test/"+envKey+"/api/ping", nil))
		if w.Code != http.StatusServiceUnavailable {
			t.Fatalf("expected 503 after killing cached adopted process, got %d", w.Code)
		}
	})

	t.Run("forged_started_timestamp", func(t *testing.T) {
		db, dir, _, envKey, p := startProxyFixture(t)
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
		db2, err := state.Open(dir, "")
		if err != nil {
			t.Fatal(err)
		}
		defer db2.Close()

		h, err := New(db2, "example.test")
		if err != nil {
			t.Fatal(err)
		}

		prefix := "/" + envKey + "/api/"
		h.routesMu.Lock()
		app := h.routes[prefix]
		app.Process.Started = p.Started + 1
		h.routes[prefix] = app
		h.routesMu.Unlock()

		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "http://example.test/"+envKey+"/api/ping", nil))
		if w.Code != http.StatusServiceUnavailable {
			t.Fatalf("expected 503 for forged Started timestamp, got %d", w.Code)
		}
	})

	t.Run("live_process_transport_errors", func(t *testing.T) {
		_, _, h, envKey, p := startProxyFixture(t)
		// Point route to an unbound port while keeping a live PID so transport
		// dial fails while alive(a.Process) remains true -> HTTP 502.
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		closedPort := ln.Addr().(*net.TCPAddr).Port
		ln.Close()

		prefix := "/" + envKey + "/api/"
		h.routesMu.Lock()
		app := h.routes[prefix]
		app.Process.Port = closedPort
		h.routes[prefix] = app
		h.routesMu.Unlock()

		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "http://example.test/"+envKey+"/api/ping", nil))
		if w.Code != http.StatusBadGateway {
			t.Fatalf("expected 502 for live process with transport dial error, got %d", w.Code)
		}
		if !alive(p) {
			t.Fatal("expected process to still be alive")
		}
	})
}

func BenchmarkProxy(b *testing.B) {
	_, _, h, envKey, _ := startProxyFixture(b)

	// Warm up connection pool and verify response.
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "http://example.test/"+envKey+"/api/ping", nil))
	if w.Code != http.StatusOK {
		b.Fatalf("warmup status=%d body=%q", w.Code, w.Body.String())
	}

	var calls atomic.Int64
	installIdentifyHook(b, func(pid int) (state.Process, error) {
		calls.Add(1)
		return identifyOS(pid)
	})

	key := "/" + envKey + "/api/"
	warm := h.metrics.snapshot(key)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("GET", "http://example.test/"+envKey+"/api/ping", nil)
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			b.Fatalf("status=%d", rec.Code)
		}
	}
	b.StopTimer()
	end := h.metrics.snapshot(key)
	reused := end.UpstreamReused - warm.UpstreamReused
	acquired := reused + (end.UpstreamNew - warm.UpstreamNew)
	samples := end.UpstreamFirstBytes - warm.UpstreamFirstBytes
	if acquired == 0 || samples != uint64(b.N) {
		b.Fatalf("unexpected proxy samples: %d acquisitions, %d first bytes for %d requests", acquired, samples, b.N)
	}
	b.ReportMetric(100*float64(reused)/float64(acquired), "reuse-%")
	b.ReportMetric((end.UpstreamFirstByteSeconds-warm.UpstreamFirstByteSeconds)*1e6/float64(samples), "us/first-byte")
	b.ReportMetric(float64(calls.Load())/float64(b.N), "identify/op")
}
