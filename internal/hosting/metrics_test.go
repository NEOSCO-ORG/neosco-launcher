package hosting

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func TestMetricsPreserveStreaming(t *testing.T) {
	c := counters{}
	recorder := httptest.NewRecorder()
	w, done := c.begin(recorder, "/lab/site/")
	if c.snapshot("/lab/site/").InFlight != 1 {
		t.Fatal("request not counted")
	}
	w.WriteHeader(503)
	if err := http.NewResponseController(w).Flush(); err != nil || !recorder.Flushed {
		t.Fatal("flush lost", err)
	}
	done()
	got := c.snapshot("/lab/site/")
	if got.Requests != 1 || got.InFlight != 0 || got.ServerErrors != 1 {
		t.Fatal(got)
	}
}

func TestFlushRecordsImplicitResponseStatus(t *testing.T) {
	var c counters
	recorder := httptest.NewRecorder()
	w, done := c.begin(recorder, "/lab/site/")
	var status atomic.Int32
	w.OnResponseStatus(func(code int) { status.Store(int32(code)) })
	if flusher, ok := any(w).(http.Flusher); !ok {
		t.Fatal("measured writer does not implement http.Flusher")
	} else {
		flusher.Flush()
	}
	if err := http.NewResponseController(w).Flush(); err != nil || !recorder.Flushed {
		t.Fatal("flush lost", err)
	}
	done()
	if status.Load() != http.StatusOK {
		t.Fatalf("implicit response status = %d, want 200", status.Load())
	}
	if got := c.snapshot("/lab/site/"); got.Requests != 1 || got.InFlight != 0 || got.ClientErrors != 0 || got.ServerErrors != 0 {
		t.Fatal(got)
	}
}

func TestCountersConcurrent(t *testing.T) {
	var c counters
	if got := c.snapshot("/lab/missing/"); got != (totals{}) {
		t.Fatalf("expected zero totals for missing route, got %+v", got)
	}

	const (
		routeCount   = 8
		workers      = 16
		itersPerWork = 150
	)
	routes := make([]string, routeCount)
	for i := range routeCount {
		routes[i] = fmt.Sprintf("/lab/app%d/", i)
	}

	stopReaders := make(chan struct{})
	var readerWG sync.WaitGroup
	for range 4 {
		readerWG.Add(1)
		go func() {
			defer readerWG.Done()
			for {
				select {
				case <-stopReaders:
					return
				default:
					for _, key := range routes {
						snap := c.snapshot(key)
						if snap.InFlight < 0 {
							t.Errorf("negative inFlight for %s: %+v", key, snap)
							return
						}
						if snap.Seconds < 0 {
							t.Errorf("negative seconds for %s: %+v", key, snap)
							return
						}
					}
				}
			}
		}()
	}

	var workerWG sync.WaitGroup
	for wID := range workers {
		workerWG.Add(1)
		go func(id int) {
			defer workerWG.Done()
			var rw noopResponseWriter
			for i := range itersPerWork {
				for rIdx, key := range routes {
					w, done := c.begin(&rw, key)
					switch (id + i + rIdx) % 3 {
					case 0:
						w.WriteHeader(http.StatusOK)
					case 1:
						w.WriteHeader(http.StatusNotFound)
					case 2:
						w.WriteHeader(http.StatusInternalServerError)
					}
					done()
				}
			}
		}(wID)
	}
	workerWG.Wait()
	close(stopReaders)
	readerWG.Wait()

	const wantRequests = uint64(workers * itersPerWork)
	const wantErrors = wantRequests / 3
	for _, key := range routes {
		got := c.snapshot(key)
		if got.Requests != wantRequests {
			t.Fatalf("route %s: got Requests=%d, want %d", key, got.Requests, wantRequests)
		}
		if got.ClientErrors != wantErrors {
			t.Fatalf("route %s: got ClientErrors=%d, want %d", key, got.ClientErrors, wantErrors)
		}
		if got.ServerErrors != wantErrors {
			t.Fatalf("route %s: got ServerErrors=%d, want %d", key, got.ServerErrors, wantErrors)
		}
		if got.InFlight != 0 {
			t.Fatalf("route %s: got InFlight=%d, want 0", key, got.InFlight)
		}
		if got.Seconds < 0 {
			t.Fatalf("route %s: got negative Seconds=%v", key, got.Seconds)
		}
	}
}

func findAppMetrics(t testing.TB, rows []ApplicationMetrics, env, app string) ApplicationMetrics {
	t.Helper()
	for _, row := range rows {
		if row.Environment == env && row.App == app {
			return row
		}
	}
	t.Fatalf("metrics row %s/%s not found in %+v", env, app, rows)
	return ApplicationMetrics{}
}

func TestHostMetricsUsesLivenessTracker(t *testing.T) {
	t.Run("spawned_zero_identify_and_exit", func(t *testing.T) {
		_, _, h, envKey, p := startProxyFixture(t)

		var calls atomic.Int64
		installIdentifyHook(t, func(pid int) (state.Process, error) {
			calls.Add(1)
			return identifyOS(pid)
		})

		rows, err := h.Metrics(state.Identity{Global: true})
		if err != nil {
			t.Fatal(err)
		}
		row := findAppMetrics(t, rows, envKey, "api")
		if !row.Active || row.ProcessAlive == nil || !*row.ProcessAlive {
			t.Fatalf("expected active running process metrics, got %+v", row)
		}
		if got := calls.Load(); got != 0 {
			t.Fatalf("expected 0 identify calls for spawned process in Host.Metrics, got %d", got)
		}

		if err := terminate(p); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(3 * time.Second)
		for h.liveness.alive(p) && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		// Reset counter because terminate(p) verifies process identity before signaling.
		calls.Store(0)

		rows, err = h.Metrics(state.Identity{Global: true})
		if err != nil {
			t.Fatal(err)
		}
		row = findAppMetrics(t, rows, envKey, "api")
		if row.ProcessAlive == nil || *row.ProcessAlive {
			t.Fatalf("expected ProcessAlive=false after spawned process exit, got %+v", row)
		}
		if got := calls.Load(); got != 0 {
			t.Fatalf("expected 0 identify calls after spawned process exit, got %d", got)
		}
	})

	t.Run("adopted_coalesced_and_cached", func(t *testing.T) {
		db, dir, _, envKey, _ := startProxyFixture(t)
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
			for range n {
				wg.Add(1)
				go func() {
					defer wg.Done()
					rows, err := h.Metrics(state.Identity{Global: true})
					if err != nil {
						errs <- err
						return
					}
					for _, row := range rows {
						if row.Environment == envKey && row.App == "api" {
							if row.ProcessAlive == nil || !*row.ProcessAlive {
								errs <- fmt.Errorf("expected ProcessAlive=true, got %+v", row)
							}
							return
						}
					}
					errs <- fmt.Errorf("missing row for %s/api", envKey)
				}()
			}
			wg.Wait()
			close(errs)
			for err := range errs {
				t.Fatal(err)
			}
		}

		// First concurrent scrape burst should coalesce into 1 identify call.
		runConcurrent(16)
		if got := calls.Load(); got != 1 {
			t.Fatalf("expected 1 coalesced identify call for adopted process, got %d", got)
		}

		// Scrapes within TTL hit the cache with 0 additional identify calls.
		advance(500 * time.Millisecond)
		runConcurrent(16)
		if got := calls.Load(); got != 1 {
			t.Fatalf("expected cached adopted liveness within TTL, got %d identify calls", got)
		}

		// Advancing past TTL triggers one coalesced refresh.
		advance(600 * time.Millisecond)
		runConcurrent(16)
		if got := calls.Load(); got != 2 {
			t.Fatalf("expected 2 identify calls after TTL expiry, got %d", got)
		}
	})

	t.Run("inactive_and_non_process_nil", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "data")
		db, err := state.Open(dir, "")
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()

		if _, err := db.CreateEnvironment("tester", "lab", "lab"); err != nil {
			t.Fatal(err)
		}
		h, err := New(db, "example.test")
		if err != nil {
			t.Fatal(err)
		}

		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		procCfg := state.Config{
			Kind:   "process",
			Path:   exe,
			Args:   []string{"-test.run=^TestHTTPFixture$", "--", "fixture"},
			Health: "/ready",
		}
		if err := h.Configure("tester", "lab", "idle-proc", procCfg, true); err != nil {
			t.Fatal(err)
		}

		siteDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(siteDir, "index.html"), []byte("ok"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := h.Configure("tester", "lab", "site", state.Config{Kind: "static", Path: siteDir}, true); err != nil {
			t.Fatal(err)
		}
		if err := h.Change("tester", "lab", "site", "start"); err != nil {
			t.Fatal(err)
		}

		var calls atomic.Int64
		installIdentifyHook(t, func(pid int) (state.Process, error) {
			calls.Add(1)
			return identifyOS(pid)
		})

		rows, err := h.Metrics(state.Identity{Global: true})
		if err != nil {
			t.Fatal(err)
		}
		idle := findAppMetrics(t, rows, "lab", "idle-proc")
		if idle.Active || idle.ProcessAlive != nil {
			t.Fatalf("expected inactive process app to have ProcessAlive=nil, got %+v", idle)
		}
		site := findAppMetrics(t, rows, "lab", "site")
		if !site.Active || site.ProcessAlive != nil {
			t.Fatalf("expected active static app to have ProcessAlive=nil, got %+v", site)
		}
		if got := calls.Load(); got != 0 {
			t.Fatalf("expected 0 identify calls for inactive/static apps, got %d", got)
		}
	})
}

func BenchmarkHostMetrics(b *testing.B) {
	self, err := identifyOS(os.Getpid())
	if err != nil {
		b.Fatal(err)
	}
	u := state.Identity{Global: true}

	for _, count := range []int{20, 50, 100} {
		b.Run(fmt.Sprintf("apps=%d", count), func(b *testing.B) {
			dir := filepath.Join(b.TempDir(), "data")
			db, err := state.Open(dir, "")
			if err != nil {
				b.Fatal(err)
			}
			defer db.Close()

			const perEnv = 10
			envCount := (count + perEnv - 1) / perEnv
			for e := range envCount {
				envKey := fmt.Sprintf("env%d", e)
				if _, err := db.CreateEnvironment("tester", envKey, envKey); err != nil {
					b.Fatal(err)
				}
			}

			h, err := New(db, "example.test")
			if err != nil {
				b.Fatal(err)
			}

			for i := range count {
				envKey := fmt.Sprintf("env%d", i/perEnv)
				appKey := fmt.Sprintf("svc%d", i)
				cfg := state.Config{
					Kind:   "process",
					Path:   self.Executable,
					Health: "/ready",
				}
				if err := db.ConfigureApp("tester", envKey, appKey, cfg, true); err != nil {
					b.Fatal(err)
				}
			}
			apps, err := db.Applications("")
			if err != nil {
				b.Fatal(err)
			}
			for _, app := range apps {
				active := app.Desired
				app.Active = &active
				proc := self
				proc.Port = app.Port
				app.Process = proc
				if err := db.SwitchProcess("tester", app, state.Process{}, nil, false); err != nil {
					b.Fatal(err)
				}
				live := &atomic.Bool{}
				live.Store(true)
				h.liveness.trackSpawned(proc, live)
			}

			var calls atomic.Int64
			installIdentifyHook(b, func(pid int) (state.Process, error) {
				calls.Add(1)
				return identifyOS(pid)
			})

			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				rows, err := h.Metrics(u)
				if err != nil {
					b.Fatal(err)
				}
				if len(rows) != count {
					b.Fatalf("got %d rows, want %d", len(rows), count)
				}
			}
			b.StopTimer()
			b.ReportMetric(float64(calls.Load())/float64(b.N), "identify/op")
		})
	}
}

type noopResponseWriter struct {
	header http.Header
}

func (w *noopResponseWriter) Header() http.Header {
	if w.header == nil {
		w.header = http.Header{}
	}
	return w.header
}

func (w *noopResponseWriter) Write(p []byte) (int, error) { return len(p), nil }
func (w *noopResponseWriter) WriteHeader(int)             {}

func BenchmarkCountersBeginParallel(b *testing.B) {
	const routeCount = 16
	routes := make([]string, routeCount)
	var c counters
	var warmWriter noopResponseWriter
	for i := range routeCount {
		routes[i] = fmt.Sprintf("/env%d/app%d/", i/4, i)
		w, done := c.begin(&warmWriter, routes[i])
		w.WriteHeader(http.StatusOK)
		done()
	}

	var workerID atomic.Uint64
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		idx := int(workerID.Add(1))
		var rw noopResponseWriter
		for pb.Next() {
			key := routes[idx%routeCount]
			idx++
			w, done := c.begin(&rw, key)
			w.WriteHeader(http.StatusOK)
			done()
		}
	})
}

func BenchmarkCountersWithHostMetrics(b *testing.B) {
	self, err := identifyOS(os.Getpid())
	if err != nil {
		b.Fatal(err)
	}
	u := state.Identity{Global: true}

	const count = 20
	const perEnv = 10
	dir := filepath.Join(b.TempDir(), "data")
	db, err := state.Open(dir, "")
	if err != nil {
		b.Fatal(err)
	}
	defer db.Close()

	for e := range (count + perEnv - 1) / perEnv {
		envKey := fmt.Sprintf("env%d", e)
		if _, err := db.CreateEnvironment("tester", envKey, envKey); err != nil {
			b.Fatal(err)
		}
	}

	h, err := New(db, "example.test")
	if err != nil {
		b.Fatal(err)
	}

	for i := range count {
		envKey := fmt.Sprintf("env%d", i/perEnv)
		appKey := fmt.Sprintf("svc%d", i)
		cfg := state.Config{
			Kind:   "process",
			Path:   self.Executable,
			Health: "/ready",
		}
		if err := db.ConfigureApp("tester", envKey, appKey, cfg, true); err != nil {
			b.Fatal(err)
		}
	}
	apps, err := db.Applications("")
	if err != nil {
		b.Fatal(err)
	}
	routes := make([]string, 0, len(apps))
	var warmWriter noopResponseWriter
	for _, app := range apps {
		active := app.Desired
		app.Active = &active
		proc := self
		proc.Port = app.Port
		app.Process = proc
		if err := db.SwitchProcess("tester", app, state.Process{}, nil, false); err != nil {
			b.Fatal(err)
		}
		live := &atomic.Bool{}
		live.Store(true)
		h.liveness.trackSpawned(proc, live)

		prefix := app.Prefix()
		routes = append(routes, prefix)
		w, done := h.metrics.begin(&warmWriter, prefix)
		w.WriteHeader(http.StatusOK)
		done()
	}

	stop := make(chan struct{})
	var scrapeErr atomic.Value
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				rows, err := h.Metrics(u)
				if err != nil {
					scrapeErr.Store(err)
					return
				}
				if len(rows) != count {
					scrapeErr.Store(fmt.Errorf("got %d rows, want %d", len(rows), count))
					return
				}
			}
		}
	}()

	var workerID atomic.Uint64
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		idx := int(workerID.Add(1))
		var rw noopResponseWriter
		for pb.Next() {
			key := routes[idx%len(routes)]
			idx++
			w, done := h.metrics.begin(&rw, key)
			w.WriteHeader(http.StatusOK)
			done()
		}
	})
	b.StopTimer()
	close(stop)
	wg.Wait()
	if v := scrapeErr.Load(); v != nil {
		b.Fatal(v)
	}
}

func TestProxyUpstreamMetricsAcrossRoutes(t *testing.T) {
	_, _, h, env, _ := startProxyFixture(t)
	key := "/" + env + "/api/"
	request := func(fixed string, status int) {
		t.Helper()
		path := key + "ping"
		if fixed != "" {
			path = "/ping"
		}
		w := httptest.NewRecorder()
		h.serveApplication(w, httptest.NewRequest("GET", "http://example.test"+path, nil), fixed)
		if w.Code != status {
			t.Fatalf("status %d for %q, want %d", w.Code, path, status)
		}
	}
	// Shared and dedicated routes to the same process use one pool.
	request("", 200)
	request(key, 200)
	request("", 200)
	got := h.metrics.snapshot(key)
	if got.UpstreamNew != 1 || got.UpstreamReused != 2 || got.UpstreamFirstBytes != 3 ||
		got.UpstreamFirstByteSeconds <= 0 || got.UpstreamFirstByteSeconds > got.Seconds {
		t.Fatalf("unexpected proxy measurements: %+v", got)
	}

	if err := h.Change("tester", env, "api", "hold"); err != nil {
		t.Fatal(err)
	}
	request("", 503)
	rows, err := h.Metrics(state.Identity{Roles: map[string]string{env: "viewer"}})
	if err != nil {
		t.Fatal(err)
	}
	row := findAppMetrics(t, rows, env, "api")
	if row.Requests != 4 || row.UpstreamNew != 1 || row.UpstreamReused != 2 ||
		row.UpstreamFirstBytes != 3 || row.UpstreamFirstByteSeconds != got.UpstreamFirstByteSeconds {
		t.Fatalf("maintenance changed upstream measurements: %+v", row)
	}
}
