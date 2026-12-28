package state

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestExportBatchQueryPlans(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "data"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	cases := []struct {
		name      string
		query     string
		wantIndex string
	}{
		{
			name:      "traffic_policy",
			query:     "EXPLAIN QUERY PLAN SELECT scope, settings FROM traffic_policy WHERE scope = ? OR (scope >= ? AND scope < ?)",
			wantIndex: "sqlite_autoindex_traffic_policy_1",
		},
		{
			name:      "error_pages",
			query:     "EXPLAIN QUERY PLAN SELECT scope, status, template, intercept FROM error_pages WHERE scope = ? OR (scope >= ? AND scope < ?)",
			wantIndex: "sqlite_autoindex_error_pages_1",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rows, err := s.readDB.Query(tc.query, "lab", "lab/", "lab0")
			if err != nil {
				t.Fatal(err)
			}
			defer rows.Close()

			var details []string
			for rows.Next() {
				var id, parent, notused int
				var detail string
				if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
					t.Fatal(err)
				}
				details = append(details, detail)
			}
			if err := rows.Err(); err != nil {
				t.Fatal(err)
			}
			plan := strings.Join(details, "\n")
			if strings.Contains(plan, "SCAN") {
				t.Fatalf("unexpected full table scan in query plan:\n%s", plan)
			}
			if !strings.Contains(plan, "SEARCH") || !strings.Contains(plan, tc.wantIndex) {
				t.Fatalf("expected SEARCH using %s in query plan, got:\n%s", tc.wantIndex, plan)
			}
		})
	}
}

func TestExportBehavior(t *testing.T) {
	t.Run("overrides ordering, sibling prefix isolation, orphan exclusion, and audit record", func(t *testing.T) {
		s, err := Open(filepath.Join(t.TempDir(), "data"), "")
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()

		must := func(err error) {
			t.Helper()
			if err != nil {
				t.Fatal(err)
			}
		}

		// Target environment plus sibling environments sharing the "lab" prefix
		// around ASCII '/' (47): '-' (45), '0' (48), and 'a' (97).
		for _, env := range []struct{ key, name string }{
			{"lab", "Lab"},
			{"lab-2", "Lab Dash"},
			{"lab0", "Lab Zero"},
			{"laba", "Lab Alpha"},
		} {
			if _, err := s.CreateEnvironment("owner", env.key, env.name); err != nil {
				t.Fatal(err)
			}
		}

		staticDir := t.TempDir()
		// Configure apps in non-alphabetical order to verify deterministic ORDER BY a.key.
		must(s.ConfigureApp("owner", "lab", "zebra", Config{Kind: "static", Path: staticDir}, true))
		must(s.ConfigureApp("owner", "lab", "alpha", Config{Kind: "static", Path: staticDir}, true))
		must(s.ConfigureApp("owner", "lab", "middle", Config{Kind: "static", Path: staticDir}, true))
		// App with no overrides must be omitted from out.Overrides.
		must(s.ConfigureApp("owner", "lab", "plain", Config{Kind: "static", Path: staticDir}, true))

		// Environment-level policy + page.
		must(s.SavePolicy("owner", "lab", `{"paths":["prefix:/env"]}`))
		must(s.SavePage("owner", PageKey{Scope: "lab", Status: 503}, Page{Template: "<h1>Env 503</h1>", Intercept: true}))

		// App overrides: alpha (policy only), middle (pages only), zebra (both).
		must(s.SavePolicy("owner", "lab/alpha", `{"paths":["prefix:/alpha"]}`))
		must(s.SavePage("owner", PageKey{Scope: "lab/middle", Status: 404}, Page{Template: "<h1>Mid 404</h1>"}))
		must(s.SavePolicy("owner", "lab/zebra", `{"paths":["prefix:/zebra"]}`))
		must(s.SavePage("owner", PageKey{Scope: "lab/zebra", Status: 502}, Page{Template: "<h1>Zebra 502</h1>", Intercept: true}))

		// Sibling environment overrides that must NOT leak into "lab".
		for _, sibling := range []string{"lab-2", "lab0", "laba"} {
			must(s.ConfigureApp("owner", sibling, "site", Config{Kind: "static", Path: staticDir}, true))
			must(s.SavePolicy("owner", sibling, `{"paths":["prefix:/sibling"]}`))
			must(s.SavePolicy("owner", sibling+"/site", `{"paths":["prefix:/sibling-site"]}`))
			must(s.SavePage("owner", PageKey{Scope: sibling, Status: 404}, Page{Template: "<h1>Sibling</h1>"}))
			must(s.SavePage("owner", PageKey{Scope: sibling + "/site", Status: 404}, Page{Template: "<h1>Sibling Site</h1>"}))
		}

		// Orphan rows under "lab/" (including malformed JSON) must be excluded and must not fail export.
		_, err = s.db.Exec("INSERT INTO traffic_policy(scope, settings) VALUES(?, ?)", "lab/orphan", "{not-json")
		must(err)
		_, err = s.db.Exec("INSERT INTO error_pages(scope, status, template, intercept) VALUES(?, ?, ?, ?)", "lab/orphan", 404, "<h1>Orphan</h1>", 0)
		must(err)

		out, err := s.Export("alice", "lab")
		must(err)

		wantOverrides := []ScopedSettings{
			{
				App:    "",
				Policy: []byte(`{"paths":["prefix:/env"]}`),
				Pages:  map[int]Page{503: {Template: "<h1>Env 503</h1>", Intercept: true}},
			},
			{
				App:    "alpha",
				Policy: []byte(`{"paths":["prefix:/alpha"]}`),
				Pages:  map[int]Page{},
			},
			{
				App:   "middle",
				Pages: map[int]Page{404: {Template: "<h1>Mid 404</h1>"}},
			},
			{
				App:    "zebra",
				Policy: []byte(`{"paths":["prefix:/zebra"]}`),
				Pages:  map[int]Page{502: {Template: "<h1>Zebra 502</h1>", Intercept: true}},
			},
		}
		if !reflect.DeepEqual(out.Overrides, wantOverrides) {
			t.Fatalf("Overrides mismatch:\ngot:  %#v\nwant: %#v", out.Overrides, wantOverrides)
		}

		events, err := s.Audit()
		must(err)
		if len(events) == 0 || events[0].Action != "environment.export" || events[0].Actor != "alice" || events[0].Target != "lab" || events[0].Outcome != OutcomeSuccess {
			t.Fatalf("unexpected latest audit event: %#v", events)
		}
	})

	t.Run("missing environment returns ErrMissing without audit row", func(t *testing.T) {
		s, err := Open(filepath.Join(t.TempDir(), "data"), "")
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()

		before, err := s.Audit()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.Export("alice", "does-not-exist"); !errors.Is(err, ErrMissing) {
			t.Fatalf("Export(missing) = %v, want ErrMissing", err)
		}
		after, err := s.Audit()
		if err != nil {
			t.Fatal(err)
		}
		if len(after) != len(before) {
			t.Fatalf("audit count changed on failed export: before=%d after=%d", len(before), len(after))
		}
	})

	t.Run("malformed policy JSON returns ErrInvalid without audit row", func(t *testing.T) {
		s, err := Open(filepath.Join(t.TempDir(), "data"), "")
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()

		if _, err := s.CreateEnvironment("owner", "lab", "Lab"); err != nil {
			t.Fatal(err)
		}
		if err := s.ConfigureApp("owner", "lab", "site", Config{Kind: "static", Path: t.TempDir()}, true); err != nil {
			t.Fatal(err)
		}
		if _, err := s.db.Exec("INSERT INTO traffic_policy(scope, settings) VALUES(?, ?)", "lab/site", "{broken"); err != nil {
			t.Fatal(err)
		}

		before, err := s.Audit()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.Export("alice", "lab"); !errors.Is(err, ErrInvalid) {
			t.Fatalf("Export(malformed policy) = %v, want ErrInvalid", err)
		}
		after, err := s.Audit()
		if err != nil {
			t.Fatal(err)
		}
		if len(after) != len(before) {
			t.Fatalf("audit count changed on invalid policy export: before=%d after=%d", len(before), len(after))
		}
	})
}

func TestExportConcurrentWrites(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "data"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	if _, err := s.CreateEnvironment("owner", "lab", "Initial Name"); err != nil {
		t.Fatal(err)
	}
	if err := s.ConfigureApp("owner", "lab", "site", Config{Kind: "static", Path: t.TempDir()}, true); err != nil {
		t.Fatal(err)
	}
	if err := s.SavePolicy("owner", "lab/site", `{"paths":["prefix:/before"]}`); err != nil {
		t.Fatal(err)
	}

	inRead := make(chan struct{})
	releaseRead := make(chan struct{})
	s.onExportRead = func() {
		close(inRead)
		<-releaseRead
	}

	type exportResult struct {
		out Portable
		err error
	}
	exportDone := make(chan exportResult, 1)
	go func() {
		out, err := s.Export("alice", "lab")
		exportDone <- exportResult{out: out, err: err}
	}()

	select {
	case <-inRead:
	case <-time.After(2 * time.Second):
		t.Fatal("Store.Export did not enter readDB snapshot transaction")
	}

	// While Store.Export holds its s.readDB snapshot transaction, concurrent
	// writes on s.db must succeed immediately without blocking.
	writeDone := make(chan error, 1)
	go func() {
		if err := s.Record("bob", "concurrent.write", "lab"); err != nil {
			writeDone <- fmt.Errorf("Record during Export failed: %w", err)
			return
		}
		if err := s.EditEnvironment("bob", "lab", "Updated Name", nil, nil); err != nil {
			writeDone <- fmt.Errorf("EditEnvironment during Export failed: %w", err)
			return
		}
		if err := s.SavePolicy("bob", "lab/site", `{"paths":["prefix:/after"]}`); err != nil {
			writeDone <- fmt.Errorf("SavePolicy during Export failed: %w", err)
			return
		}
		writeDone <- nil
	}()

	select {
	case err := <-writeDone:
		close(releaseRead)
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		close(releaseRead)
		t.Fatal("concurrent s.db writes blocked while Store.Export was reading")
	}

	res := <-exportDone
	if res.err != nil {
		t.Fatalf("Store.Export failed: %v", res.err)
	}
	// Verify snapshot isolation: Export must see the pre-write policy and name.
	if res.out.Name != "Initial Name" {
		t.Fatalf("Export saw post-snapshot name %q, want %q", res.out.Name, "Initial Name")
	}
	if len(res.out.Overrides) != 1 || string(res.out.Overrides[0].Policy) != `{"paths":["prefix:/before"]}` {
		t.Fatalf("Export did not preserve read snapshot overrides: %#v", res.out.Overrides)
	}

	events, err := s.Audit()
	if err != nil {
		t.Fatal(err)
	}
	foundExport := false
	for _, ev := range events {
		if ev.Action == "environment.export" && ev.Actor == "alice" && ev.Target == "lab" {
			foundExport = true
			break
		}
	}
	if !foundExport {
		t.Fatalf("expected environment.export audit record after concurrent export, got %#v", events)
	}
}

var (
	exportCountDriverOnce sync.Once
	exportCountingActive  atomic.Bool
	exportReadQueries     atomic.Int64
	exportWriteExecs      atomic.Int64
)

type exportCountDriver struct {
	base driver.Driver
}

func (d exportCountDriver) Open(name string) (driver.Conn, error) {
	conn, err := d.base.Open(name)
	if err != nil {
		return nil, err
	}
	return &exportCountConn{
		Conn:     conn,
		readOnly: strings.Contains(name, "_query_only=on"),
	}, nil
}

type exportCountConn struct {
	driver.Conn
	readOnly bool
}

func (c *exportCountConn) countStatement() {
	if !exportCountingActive.Load() {
		return
	}
	if c.readOnly {
		exportReadQueries.Add(1)
	} else {
		exportWriteExecs.Add(1)
	}
}

func (c *exportCountConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	c.countStatement()
	if qc, ok := c.Conn.(driver.QueryerContext); ok {
		return qc.QueryContext(ctx, query, args)
	}
	return nil, driver.ErrSkip
}

func (c *exportCountConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	c.countStatement()
	if ec, ok := c.Conn.(driver.ExecerContext); ok {
		return ec.ExecContext(ctx, query, args)
	}
	return nil, driver.ErrSkip
}

func (c *exportCountConn) Prepare(query string) (driver.Stmt, error) {
	stmt, err := c.Conn.Prepare(query)
	if err != nil {
		return nil, err
	}
	return &exportCountStmt{Stmt: stmt, conn: c}, nil
}

type exportCountStmt struct {
	driver.Stmt
	conn *exportCountConn
}

func (s *exportCountStmt) Exec(args []driver.Value) (driver.Result, error) {
	s.conn.countStatement()
	return s.Stmt.Exec(args)
}

func (s *exportCountStmt) Query(args []driver.Value) (driver.Rows, error) {
	s.conn.countStatement()
	return s.Stmt.Query(args)
}

func registerExportCountDriver(t *testing.T) string {
	t.Helper()
	const driverName = "sqlite-export-count"
	exportCountDriverOnce.Do(func() {
		probe, err := sql.Open("sqlite", ":memory:")
		if err != nil {
			panic(err)
		}
		base := probe.Driver()
		probe.Close()
		sql.Register(driverName, exportCountDriver{base: base})
	})
	return driverName
}

func TestExportQueryCountConstant(t *testing.T) {
	driverName := registerExportCountDriver(t)

	for _, appCount := range []int{0, 10, 100} {
		t.Run(fmt.Sprintf("%d_apps", appCount), func(t *testing.T) {
			s, err := OpenDriver(filepath.Join(t.TempDir(), "data"), "", driverName)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()

			seedExportBenchEnv(t, s, "scale", appCount)

			exportReadQueries.Store(0)
			exportWriteExecs.Store(0)
			exportCountingActive.Store(true)
			out, err := s.Export("owner", "scale")
			exportCountingActive.Store(false)
			if err != nil {
				t.Fatal(err)
			}
			if len(out.Apps) != appCount {
				t.Fatalf("len(out.Apps) = %d, want %d", len(out.Apps), appCount)
			}

			reads := exportReadQueries.Load()
			writes := exportWriteExecs.Load()
			if reads != 5 {
				t.Fatalf("readDB query count for %d apps = %d, want constant 5", appCount, reads)
			}
			if writes != 1 {
				t.Fatalf("db write count for %d apps = %d, want constant 1 (audit insert)", appCount, writes)
			}
		})
	}
}

func seedExportBenchEnv(tb testing.TB, s *Store, env string, appCount int) {
	tb.Helper()
	if _, err := s.CreateEnvironment("owner", env, "Benchmark Env"); err != nil {
		tb.Fatal(err)
	}
	if err := s.SavePolicy("owner", env, `{"paths":["prefix:/admin"]}`); err != nil {
		tb.Fatal(err)
	}
	if err := s.SavePage("owner", PageKey{Scope: env, Status: 503}, Page{Template: "<h1>Busy</h1>", Intercept: true}); err != nil {
		tb.Fatal(err)
	}
	staticDir := tb.TempDir()
	for i := 0; i < appCount; i++ {
		appKey := fmt.Sprintf("app-%04d", i)
		if err := s.ConfigureApp("owner", env, appKey, Config{Kind: "static", Path: staticDir}, true); err != nil {
			tb.Fatalf("ConfigureApp(%s): %v", appKey, err)
		}
		if i%5 == 0 {
			scope := env + "/" + appKey
			if err := s.SavePolicy("owner", scope, `{"paths":["prefix:/private"]}`); err != nil {
				tb.Fatalf("SavePolicy(%s): %v", scope, err)
			}
			if err := s.SavePage("owner", PageKey{Scope: scope, Status: 404}, Page{Template: "<h1>Not Found</h1>"}); err != nil {
				tb.Fatalf("SavePage(%s): %v", scope, err)
			}
		}
	}
}

func BenchmarkExport(b *testing.B) {
	for _, appCount := range []int{100, 1000} {
		b.Run(fmt.Sprintf("%d_apps", appCount), func(b *testing.B) {
			s, err := Open(filepath.Join(b.TempDir(), "data"), "")
			if err != nil {
				b.Fatal(err)
			}
			defer s.Close()
			seedExportBenchEnv(b, s, "bench", appCount)

			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				out, err := s.Export("owner", "bench")
				if err != nil {
					b.Fatal(err)
				}
				if len(out.Apps) != appCount {
					b.Fatalf("len(out.Apps) = %d, want %d", len(out.Apps), appCount)
				}
			}
		})
	}
}
