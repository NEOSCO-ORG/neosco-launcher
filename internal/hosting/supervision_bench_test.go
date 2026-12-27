package hosting

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
	"modernc.org/sqlite"
)

var (
	registerSupervisionCounterOnce sync.Once
	supervisionReadQueries         atomic.Int64
)

const supervisionCountingDriverName = "sqlite-supervision-query-counter"

type supervisionCountingDriver struct {
	base sqlite.Driver
}

func (d *supervisionCountingDriver) Open(name string) (driver.Conn, error) {
	c, err := d.base.Open(name)
	if err != nil {
		return nil, err
	}
	return &supervisionCountingConn{Conn: c}, nil
}

type supervisionCountingConn struct {
	driver.Conn
}

func (c *supervisionCountingConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	supervisionReadQueries.Add(1)
	if q, ok := c.Conn.(driver.QueryerContext); ok {
		return q.QueryContext(ctx, query, args)
	}
	return nil, driver.ErrSkip
}

func (c *supervisionCountingConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	if e, ok := c.Conn.(driver.ExecerContext); ok {
		return e.ExecContext(ctx, query, args)
	}
	return nil, driver.ErrSkip
}

func (c *supervisionCountingConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	if p, ok := c.Conn.(driver.ConnPrepareContext); ok {
		return p.PrepareContext(ctx, query)
	}
	return c.Conn.Prepare(query)
}

func (c *supervisionCountingConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	if b, ok := c.Conn.(driver.ConnBeginTx); ok {
		return b.BeginTx(ctx, opts)
	}
	return c.Conn.Begin()
}

func openSupervisionCountingStore(tb testing.TB) *state.Store {
	tb.Helper()
	registerSupervisionCounterOnce.Do(func() {
		sql.Register(supervisionCountingDriverName, &supervisionCountingDriver{})
	})
	if os.Getenv("NEOSCO_BLOCK_SIZE") == "" {
		tb.Setenv("NEOSCO_BLOCK_SIZE", "128")
	}
	db, err := state.OpenDriver(filepath.Join(tb.TempDir(), "state"), "", supervisionCountingDriverName)
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { db.Close() })
	return db
}

func setupHealthyProcessAppsWithStore(tb testing.TB, db *state.Store, count int, policy state.Supervision, handler http.HandlerFunc) (*Host, []state.Application) {
	tb.Helper()
	if _, err := db.CreateEnvironment("owner", "lab", "Lab"); err != nil {
		tb.Fatal(err)
	}
	baseProc, err := identify(os.Getpid())
	if err != nil {
		tb.Fatal(err)
	}
	if handler == nil {
		handler = func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}
	}
	srv := httptest.NewServer(handler)
	tb.Cleanup(srv.Close)
	port := srv.Listener.Addr().(*net.TCPAddr).Port

	apps := make([]state.Application, 0, count)
	for i := range count {
		key := fmt.Sprintf("app-%03d", i+1)
		p := baseProc
		p.Port = port
		cfg := state.Config{
			Kind:      "process",
			Path:      p.Executable,
			Args:      []string{"--serve"},
			Probe:     "http",
			Health:    "/health",
			Variables: map[string]string{"APP_ENV": "lab", "APP_KEY": key},
		}
		if err := db.ConfigureApp("owner", "lab", key, cfg, true); err != nil {
			tb.Fatal(err)
		}
		if err := db.SetSupervision("owner", "lab", key, policy); err != nil {
			tb.Fatal(err)
		}
		a := state.Application{Environment: "lab", Key: key, Desired: cfg, Active: &cfg, Process: p, Supervision: policy}
		if err := db.Transition("owner", a, "start"); err != nil {
			tb.Fatal(err)
		}
		apps = append(apps, a)
	}
	h, err := New(db, "example.test")
	if err != nil {
		tb.Fatal(err)
	}
	return h, apps
}

func setupHealthyProcessApps(tb testing.TB, count int, policy state.Supervision) (*Host, *state.Store, []state.Application) {
	tb.Helper()
	if os.Getenv("NEOSCO_BLOCK_SIZE") == "" {
		tb.Setenv("NEOSCO_BLOCK_SIZE", "128")
	}
	db, err := state.Open(filepath.Join(tb.TempDir(), "state"), "")
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { db.Close() })
	h, apps := setupHealthyProcessAppsWithStore(tb, db, count, policy, nil)
	return h, db, apps
}

func TestSuperviseHealthySteadyStateSkipsReReads(t *testing.T) {
	policy := state.Supervision{Crash: true, Unhealthy: true, Failures: 3, Backoff: 10, Limit: 3}
	for _, n := range []int{10, 50, 100} {
		t.Run(fmt.Sprintf("apps=%d", n), func(t *testing.T) {
			db := openSupervisionCountingStore(t)
			h, apps := setupHealthyProcessAppsWithStore(t, db, n, policy, nil)

			// Seed a prior probe failure on the first app to confirm recordProbe
			// and liveness tracking still run on the steady-state fast path.
			h.recordProbe(apps[0], false)
			if _, ok := h.failures.Load(apps[0].Prefix()); !ok {
				t.Fatal("expected seeded failure before healthy tick")
			}

			supervisionReadQueries.Store(0)
			h.supervise(t.Context(), time.Now())
			gotQueries := supervisionReadQueries.Load()

			if gotQueries != 1 {
				t.Fatalf("N=%d healthy steady-state tick executed %d SQLite read queries, want 1", n, gotQueries)
			}
			if _, ok := h.failures.Load(apps[0].Prefix()); ok {
				t.Fatal("healthy steady-state tick did not clear failure counter")
			}
			h.liveness.mu.RLock()
			entry, observed := h.liveness.adopted[apps[0].Process]
			h.liveness.mu.RUnlock()
			if !observed || !entry.alive {
				t.Fatalf("expected liveness.observeAvailable to record healthy process, got observed=%v entry=%+v", observed, entry)
			}
		})
	}
}

func TestSuperviseEvaluatesUnhealthyRecoveringAndMemoryApps(t *testing.T) {
	t.Run("unhealthy_evaluates", func(t *testing.T) {
		db := openSupervisionCountingStore(t)
		policy := state.Supervision{Crash: true, Unhealthy: true, Failures: 2, Backoff: 10, Limit: 3}
		h, _ := setupHealthyProcessAppsWithStore(t, db, 1, policy, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
		})
		now := time.Now()
		h.supervise(t.Context(), now)
		supervisionReadQueries.Store(0)
		h.supervise(t.Context(), now.Add(5*time.Second))
		if q := supervisionReadQueries.Load(); q < 3 {
			t.Fatalf("expected unhealthy app to re-read Application and Pending, got %d queries", q)
		}
		a, ok, err := db.Application("lab", "app-001")
		if err != nil || !ok {
			t.Fatalf("Application lookup failed: ok=%v err=%v", ok, err)
		}
		if a.Recovery.Due == 0 {
			t.Fatalf("expected unhealthy app to schedule recovery, got %+v", a.Recovery)
		}
	})

	t.Run("recovering_evaluates_when_healthy", func(t *testing.T) {
		db := openSupervisionCountingStore(t)
		policy := state.Supervision{Crash: true, Unhealthy: true, Failures: 2, Backoff: 10, Limit: 3}
		h, apps := setupHealthyProcessAppsWithStore(t, db, 1, policy, nil)
		a := apps[0]
		a.Recovery = state.Recovery{Attempts: 1, Due: time.Now().Add(time.Minute).Unix()}
		if err := db.SaveRecovery(a, "retry-scheduled"); err != nil {
			t.Fatal(err)
		}
		now := time.Now()
		supervisionReadQueries.Store(0)
		h.supervise(t.Context(), now)
		if q := supervisionReadQueries.Load(); q < 3 {
			t.Fatalf("expected recovering app to re-read Application and Pending, got %d queries", q)
		}
		cur, ok, err := db.Application("lab", "app-001")
		if err != nil || !ok {
			t.Fatalf("Application lookup failed: ok=%v err=%v", ok, err)
		}
		if cur.Recovery.Due != 0 || cur.Recovery.Attempts != 1 {
			t.Fatalf("expected Due to cancel while keeping Attempts=1, got %+v", cur.Recovery)
		}
		// After 5 healthy minutes, recovery budget resets to empty.
		h.supervise(t.Context(), now.Add(5*time.Minute))
		cur, ok, err = db.Application("lab", "app-001")
		if err != nil || !ok {
			t.Fatalf("Application lookup failed: ok=%v err=%v", ok, err)
		}
		if cur.Recovery != (state.Recovery{}) {
			t.Fatalf("expected stable recovery reset, got %+v", cur.Recovery)
		}
	})

	t.Run("memory_monitored_evaluates_when_healthy", func(t *testing.T) {
		db := openSupervisionCountingStore(t)
		policy := state.Supervision{MemoryMiB: 1, MemorySeconds: 10, Failures: 2, Backoff: 10, Limit: 3}
		h, _ := setupHealthyProcessAppsWithStore(t, db, 1, policy, nil)
		now := time.Now()
		supervisionReadQueries.Store(0)
		h.supervise(t.Context(), now)
		if q := supervisionReadQueries.Load(); q < 3 {
			t.Fatalf("expected memory-monitored app to re-read Application and Pending, got %d queries", q)
		}
		h.supervise(t.Context(), now.Add(10*time.Second))
		incidents, err := db.Incidents(state.Identity{Global: true})
		if err != nil {
			t.Fatal(err)
		}
		if len(incidents) == 0 {
			t.Fatal("expected sustained high memory incident to be reported")
		}
	})

	t.Run("evaluate_skips_missing_or_modified_row", func(t *testing.T) {
		db := openSupervisionCountingStore(t)
		policy := state.Supervision{Crash: true, Unhealthy: true, Failures: 2, Backoff: 10, Limit: 3}
		h, apps := setupHealthyProcessAppsWithStore(t, db, 1, policy, nil)
		now := time.Now()

		// Missing row returns nil without error.
		missing := apps[0]
		missing.Key = "does-not-exist"
		if err := h.evaluate(t.Context(), missing, false, 2, 0, now); err != nil {
			t.Fatalf("missing row returned error: %v", err)
		}

		// Modified row (e.g., display name changed concurrently) returns nil without scheduling recovery.
		stale, ok, err := db.Application("lab", "app-001")
		if err != nil || !ok {
			t.Fatalf("Application lookup failed: ok=%v err=%v", ok, err)
		}
		if err := db.SetDisplayName("owner", "lab", "app-001", "Renamed"); err != nil {
			t.Fatal(err)
		}
		if err := h.evaluate(t.Context(), stale, false, 2, 0, now); err != nil {
			t.Fatalf("stale row returned error: %v", err)
		}
		cur, ok, err := db.Application("lab", "app-001")
		if err != nil || !ok {
			t.Fatalf("Application lookup failed: ok=%v err=%v", ok, err)
		}
		if cur.Recovery != (state.Recovery{}) {
			t.Fatalf("stale evaluate unexpectedly modified recovery: %+v", cur.Recovery)
		}
	})
}

func BenchmarkSuperviseHealthyApps(b *testing.B) {
	policy := state.Supervision{Crash: true, Unhealthy: true, Failures: 3, Backoff: 10, Limit: 3}
	for _, n := range []int{10, 50, 100} {
		b.Run(fmt.Sprintf("apps=%d", n), func(b *testing.B) {
			h, _, _ := setupHealthyProcessApps(b, n, policy)
			now := time.Now()
			h.supervise(b.Context(), now)
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				now = now.Add(5 * time.Second)
				h.supervise(b.Context(), now)
			}
		})
	}
}
