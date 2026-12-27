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
	if c.apps["/lab/site/"].InFlight != 1 {
		t.Fatal("request not counted")
	}
	w.WriteHeader(503)
	if err := http.NewResponseController(w).Flush(); err != nil || !recorder.Flushed {
		t.Fatal("flush lost", err)
	}
	done()
	totals := c.apps["/lab/site/"]
	if totals.Requests != 1 || totals.InFlight != 0 || totals.ServerErrors != 1 {
		t.Fatal(totals)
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
