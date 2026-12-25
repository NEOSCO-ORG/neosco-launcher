package admin

import (
	"context"
	"crypto/rand"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/hosting"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
	"modernc.org/sqlite"
)

var (
	registerCountingDriverOnce sync.Once
	queryCounter               atomic.Int64
)

const countingDriverName = "sqlite-query-counter"

type countingDriver struct {
	base sqlite.Driver
}

func (d *countingDriver) Open(name string) (driver.Conn, error) {
	c, err := d.base.Open(name)
	if err != nil {
		return nil, err
	}
	return &countingConn{Conn: c}, nil
}

type countingConn struct {
	driver.Conn
}

func (c *countingConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	queryCounter.Add(1)
	if q, ok := c.Conn.(driver.QueryerContext); ok {
		return q.QueryContext(ctx, query, args)
	}
	return nil, driver.ErrSkip
}

func (c *countingConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	if e, ok := c.Conn.(driver.ExecerContext); ok {
		return e.ExecContext(ctx, query, args)
	}
	return nil, driver.ErrSkip
}

func (c *countingConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	if p, ok := c.Conn.(driver.ConnPrepareContext); ok {
		return p.PrepareContext(ctx, query)
	}
	return c.Conn.Prepare(query)
}

func (c *countingConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	if b, ok := c.Conn.(driver.ConnBeginTx); ok {
		return b.BeginTx(ctx, opts)
	}
	return c.Conn.Begin()
}

func openCountingStore(tb testing.TB) (*state.Store, string) {
	tb.Helper()
	registerCountingDriverOnce.Do(func() {
		sql.Register(countingDriverName, &countingDriver{})
	})
	tb.Setenv("NEOSCO_BLOCK_SIZE", "64")
	dir := filepath.Join(tb.TempDir(), "data")
	db, err := state.OpenDriver(dir, "", countingDriverName)
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { db.Close() })
	return db, dir
}

func newBatchTestServer(tb testing.TB) (*Server, string, string) {
	tb.Helper()
	db, dir := openCountingStore(tb)
	code := rand.Text()
	s, err := New(db, host, "test", code, func() {}, fstest.MapFS{"index.html": {Data: []byte("test")}})
	if err != nil {
		tb.Fatal(err)
	}
	h, err := hosting.New(db, "example.test")
	if err != nil {
		tb.Fatal(err)
	}
	s.WithHost(h)
	return s, code, dir
}

func seedReleaseProcessApps(tb testing.TB, s *Server, env string, count int) state.Identity {
	tb.Helper()
	if err := s.db.Claim(state.Account{Username: "owner", Salt: []byte("salt"), Hash: []byte("hash")}); err != nil {
		tb.Fatal(err)
	}
	_, ownerID, err := s.db.Lookup("owner")
	if err != nil {
		tb.Fatal(err)
	}
	if _, err := s.db.CreateEnvironment("owner", env, "Lab"); err != nil {
		tb.Fatal(err)
	}
	if err := s.db.SetSource("owner", env, "store", "https://releases.example.test", "secret-token"); err != nil {
		tb.Fatal(err)
	}
	sources, err := s.db.Sources(env)
	if err != nil || len(sources) != 1 {
		tb.Fatal("sources", sources, err)
	}
	src := sources[0]
	fileTrue := true
	if err := s.db.SaveShared("owner", state.SharedChange{
		Name:         "SHARED_CERT",
		Value:        "cert-data",
		File:         &fileTrue,
		Environments: []string{env},
	}); err != nil {
		tb.Fatal(err)
	}
	for i := 0; i < count; i++ {
		key := fmt.Sprintf("app-%02d", i)
		cfg := state.Config{
			Kind:   "process",
			Path:   "/usr/bin/app",
			Args:   []string{"{release}/server"},
			Health: "/health",
			Release: &state.Release{
				Source:     src.Name,
				Repository: "org/app",
				Channel:    "stable",
				Component:  key,
				Variant:    "linux-amd64",
				Version:    "1.0.0",
				SHA:        fmt.Sprintf("%064d", i+1),
				Commit:     "abc123",
			},
		}
		app := state.Application{Environment: env, Key: key, Desired: cfg}
		if err := s.db.Publish(ownerID, app, src, "install", true); err != nil {
			tb.Fatal(err)
		}
		if err := s.db.SaveSecret("owner", env, key, "Z_TOKEN", "val-z", false, nil); err != nil {
			tb.Fatal(err)
		}
		if err := s.db.SaveSecret("owner", env, key, "A_KEY", "val-a", false, &fileTrue); err != nil {
			tb.Fatal(err)
		}
		if err := s.db.GrantShared("owner", env, key, "SHARED_CERT", false); err != nil {
			tb.Fatal(err)
		}
	}
	return ownerID
}

func callApplications(s *Server, env string, id state.Identity) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, "http://"+host+api+"environments/"+env+"/apps", nil)
	r.SetPathValue("key", env)
	w := httptest.NewRecorder()
	s.applications(w, r, session{user: id.Username, identity: id})
	return w
}

func TestApplicationsQueryCount(t *testing.T) {
	for _, n := range []int{1, 10, 25} {
		t.Run(fmt.Sprintf("global_admin_%d_apps", n), func(t *testing.T) {
			s, _, _ := newBatchTestServer(t)
			ownerID := seedReleaseProcessApps(t, s, "lab", n)

			queryCounter.Store(0)
			w := callApplications(s, "lab", ownerID)
			got := queryCounter.Load()
			if w.Code != http.StatusOK {
				t.Fatalf("status %d, body %s", w.Code, w.Body.String())
			}
			t.Logf("N=%d global admin queries=%d", n, got)
			if got > 5 {
				t.Fatalf("N=%d: executed %d SQL queries, want <= 5", n, got)
			}
		})
	}

	t.Run("role_gating_and_empty_env", func(t *testing.T) {
		s, _, _ := newBatchTestServer(t)
		ownerID := seedReleaseProcessApps(t, s, "lab", 10)
		if _, err := s.db.CreateEnvironment("owner", "empty", "Empty"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.db.CreateEnvironment("owner", "norel", "NoRelease"); err != nil {
			t.Fatal(err)
		}
		if err := s.db.ConfigureApp("owner", "norel", "site", state.Config{Kind: "static", Path: "/srv/site"}, true); err != nil {
			t.Fatal(err)
		}

		envAdmin := state.Identity{Username: "envadmin", Roles: map[string]string{"lab": "admin", "norel": "admin"}}
		operator := state.Identity{Username: "op", Roles: map[string]string{"lab": "operator"}}
		viewer := state.Identity{Username: "view", Roles: map[string]string{"lab": "viewer"}}

		cases := []struct {
			name string
			env  string
			id   state.Identity
			max  int64
		}{
			{"env_admin_10_apps", "lab", envAdmin, 2},
			{"operator_10_apps", "lab", operator, 2},
			{"viewer_10_apps", "lab", viewer, 1},
			{"env_admin_no_release", "norel", envAdmin, 1},
			{"global_admin_empty_env", "empty", ownerID, 2},
		}
		for _, tc := range cases {
			queryCounter.Store(0)
			w := callApplications(s, tc.env, tc.id)
			got := queryCounter.Load()
			if w.Code != http.StatusOK {
				t.Fatalf("%s: status %d, body %s", tc.name, w.Code, w.Body.String())
			}
			t.Logf("%s: queries=%d", tc.name, got)
			if got > tc.max {
				t.Fatalf("%s: executed %d SQL queries, want <= %d", tc.name, got, tc.max)
			}
		}
	})
}

func TestApplicationsParity(t *testing.T) {
	s, _, dir := newBatchTestServer(t)
	if err := s.db.Claim(state.Account{Username: "owner", Salt: []byte("salt"), Hash: []byte("hash")}); err != nil {
		t.Fatal(err)
	}
	_, ownerID, err := s.db.Lookup("owner")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.CreateEnvironment("owner", "lab", "Lab"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.CreateEnvironment("owner", "empty", "Empty"); err != nil {
		t.Fatal(err)
	}
	if err := s.db.SetSource("owner", "lab", "store", "https://releases.example.test", "tok"); err != nil {
		t.Fatal(err)
	}
	sources, err := s.db.Sources("lab")
	if err != nil || len(sources) != 1 {
		t.Fatal(sources, err)
	}
	src := sources[0]

	fileTrue := true
	fileFalse := false
	if err := s.db.SaveShared("owner", state.SharedChange{
		Name:         "SHARED_FILE",
		Value:        "shared-file-val",
		File:         &fileTrue,
		Environments: []string{"lab"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.db.SaveShared("owner", state.SharedChange{
		Name:         "SHARED_ENV",
		Value:        "shared-env-val",
		File:         &fileFalse,
		Environments: []string{"lab"},
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Release-backed process app with > retain_artifacts deployments, process secrets, and shared file grant.
	baseCfg := func(ver string) state.Config {
		return state.Config{
			Kind:   "process",
			Path:   "/usr/bin/api",
			Args:   []string{"{release}/api"},
			Health: "/health",
			Release: &state.Release{
				Source:     src.Name,
				Repository: "org/api",
				Channel:    "stable",
				Component:  "api",
				Variant:    "linux-amd64",
				Version:    ver,
				SHA:        fmt.Sprintf("%064s", ver),
				Commit:     "c-" + ver,
			},
		}
	}
	if err := s.db.Publish(ownerID, state.Application{Environment: "lab", Key: "api", Desired: baseCfg("1.0.0")}, src, "install", true); err != nil {
		t.Fatal(err)
	}
	// Insert extra deployment rows directly so deployments count (5) exceeds retain_artifacts (2).
	if _, err := s.db.SetRetention("owner", "lab", "api", 2); err != nil {
		t.Fatal(err)
	}
	rawDB, err := sql.Open("sqlite", filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer rawDB.Close()
	for _, ver := range []string{"1.0.1", "1.0.2", "1.0.3", "1.0.4"} {
		b, _ := json.Marshal(baseCfg(ver))
		if _, err := rawDB.Exec("INSERT INTO deployments(environment,app,actor,config) VALUES('lab','api','owner',?)", string(b)); err != nil {
			t.Fatal(err)
		}
	}
	// Update desired to match 1.0.4 so InstalledUnchanged is true when SecretRevision == AppliedRevision,
	// wait: after adding secrets, SecretRevision increments so InstalledUnchanged becomes false.
	if err := s.db.SaveSecret("owner", "lab", "api", "Z_PLAIN", "z", false, &fileFalse); err != nil {
		t.Fatal(err)
	}
	if err := s.db.SaveSecret("owner", "lab", "api", "B_FILE", "b", false, &fileTrue); err != nil {
		t.Fatal(err)
	}
	if err := s.db.GrantShared("owner", "lab", "api", "SHARED_FILE", false); err != nil {
		t.Fatal(err)
	}
	if err := s.db.GrantShared("owner", "lab", "api", "SHARED_ENV", false); err != nil {
		t.Fatal(err)
	}

	// 2. Release-backed process app with 0 deployments and 0 secrets/file variables.
	zeroCfg := state.Config{
		Kind:   "process",
		Path:   "/usr/bin/zero",
		Args:   []string{"{release}/zero"},
		Health: "/health",
		Release: &state.Release{
			Source:     src.Name,
			Repository: "org/zero",
			Channel:    "stable",
			Component:  "zero",
			Variant:    "linux-amd64",
			Version:    "0.1.0",
			SHA:        strings.Repeat("a", 64),
			Commit:     "zero1",
		},
	}
	if err := s.db.ConfigureApp("owner", "lab", "zero", zeroCfg, true); err != nil {
		t.Fatal(err)
	}

	// 3. Release-backed static app with 1 deployment and unchanged config (InstalledUnchanged == true).
	staticCfg := state.Config{
		Kind: "static",
		Path: "/srv/web",
		Release: &state.Release{
			Source:     src.Name,
			Repository: "org/web",
			Channel:    "stable",
			Component:  "web",
			Variant:    "static",
			Version:    "2.0.0",
			SHA:        strings.Repeat("b", 64),
			Commit:     "web1",
		},
	}
	if err := s.db.Publish(ownerID, state.Application{Environment: "lab", Key: "web", Desired: staticCfg}, src, "install", true); err != nil {
		t.Fatal(err)
	}

	roles := map[string]state.Identity{
		"global":   ownerID,
		"envadmin": {Username: "envadmin", Roles: map[string]string{"lab": "admin", "empty": "admin"}},
		"operator": {Username: "op", Roles: map[string]string{"lab": "operator", "empty": "operator"}},
		"viewer":   {Username: "view", Roles: map[string]string{"lab": "viewer", "empty": "viewer"}},
	}

	for roleName, id := range roles {
		t.Run("lab_"+roleName, func(t *testing.T) {
			w := callApplications(s, "lab", id)
			if w.Code != http.StatusOK {
				t.Fatalf("status %d: %s", w.Code, w.Body.String())
			}
			var payload map[string]any
			if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
				t.Fatal(err)
			}
			if roleName == "global" {
				if _, ok := payload["missing"]; !ok {
					t.Fatal("global admin missing 'missing' field")
				}
			} else {
				if _, ok := payload["missing"]; ok {
					t.Fatalf("%s unexpectedly received 'missing' field", roleName)
				}
			}
			appsList := payload["apps"].([]any)
			if len(appsList) != 3 {
				t.Fatalf("got %d apps, want 3", len(appsList))
			}
			byKey := map[string]map[string]any{}
			for _, item := range appsList {
				m := item.(map[string]any)
				byKey[m["key"].(string)] = m
			}

			// Verify 'api'
			apiRow := byKey["api"]
			if roleName == "global" {
				if !reflect.DeepEqual(apiRow["secrets"], []any{"B_FILE", "Z_PLAIN"}) {
					t.Fatalf("api secrets = %#v, want [B_FILE Z_PLAIN]", apiRow["secrets"])
				}
				if !reflect.DeepEqual(apiRow["fileVariables"], []any{"B_FILE", "SHARED_FILE"}) {
					t.Fatalf("api fileVariables = %#v, want [B_FILE SHARED_FILE]", apiRow["fileVariables"])
				}
				hist := apiRow["history"].([]any)
				if len(hist) != 2 {
					t.Fatalf("api history len = %d, want 2", len(hist))
				}
				first := hist[0].(map[string]any)["release"].(map[string]any)["version"]
				second := hist[1].(map[string]any)["release"].(map[string]any)["version"]
				if first != "1.0.4" || second != "1.0.3" {
					t.Fatalf("api history versions = [%v, %v], want [1.0.4, 1.0.3]", first, second)
				}
				if apiRow["installedUnchanged"] != false {
					t.Fatalf("api installedUnchanged = %v, want false", apiRow["installedUnchanged"])
				}
			} else {
				if _, ok := apiRow["secrets"]; ok {
					t.Fatalf("%s unexpectedly received secrets", roleName)
				}
				if _, ok := apiRow["fileVariables"]; ok {
					t.Fatalf("%s unexpectedly received fileVariables", roleName)
				}
				if roleName == "viewer" {
					if _, ok := apiRow["history"]; ok {
						t.Fatal("viewer unexpectedly received history")
					}
					if _, ok := apiRow["installedUnchanged"]; ok {
						t.Fatal("viewer unexpectedly received installedUnchanged")
					}
				} else {
					// envadmin / operator: installedUnchanged is false, so history is omitted
					if apiRow["installedUnchanged"] != false {
						t.Fatalf("%s api installedUnchanged = %v, want false", roleName, apiRow["installedUnchanged"])
					}
					if _, ok := apiRow["history"]; ok {
						t.Fatalf("%s api unexpectedly received history when installedUnchanged=false", roleName)
					}
				}
			}

			// Verify 'zero' (0 deployments, 0 secrets, 0 fileVariables) -> must be [] not null!
			zeroRow := byKey["zero"]
			if roleName == "global" {
				if zeroRow["secrets"] == nil || len(zeroRow["secrets"].([]any)) != 0 {
					t.Fatalf("zero secrets = %#v, want []", zeroRow["secrets"])
				}
				if zeroRow["fileVariables"] == nil || len(zeroRow["fileVariables"].([]any)) != 0 {
					t.Fatalf("zero fileVariables = %#v, want []", zeroRow["fileVariables"])
				}
				if zeroRow["history"] == nil || len(zeroRow["history"].([]any)) != 0 {
					t.Fatalf("zero history = %#v, want []", zeroRow["history"])
				}
			}

			// Verify 'web' (static app with 1 deployment, unchanged == true)
			webRow := byKey["web"]
			if _, ok := webRow["secrets"]; ok {
				t.Fatal("static app unexpectedly has secrets")
			}
			if _, ok := webRow["fileVariables"]; ok {
				t.Fatal("static app unexpectedly has fileVariables")
			}
			if roleName == "global" || roleName == "envadmin" || roleName == "operator" {
				if webRow["installedUnchanged"] != true {
					t.Fatalf("%s web installedUnchanged = %v, want true", roleName, webRow["installedUnchanged"])
				}
				hist := webRow["history"].([]any)
				if len(hist) != 1 || hist[0].(map[string]any)["release"].(map[string]any)["version"] != "2.0.0" {
					t.Fatalf("%s web history = %#v", roleName, hist)
				}
			} else {
				if _, ok := webRow["history"]; ok {
					t.Fatal("viewer unexpectedly received web history")
				}
			}
		})

		t.Run("empty_"+roleName, func(t *testing.T) {
			w := callApplications(s, "empty", id)
			if w.Code != http.StatusOK {
				t.Fatalf("status %d: %s", w.Code, w.Body.String())
			}
			var payload map[string]any
			if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
				t.Fatal(err)
			}
			if payload["apps"] == nil || len(payload["apps"].([]any)) != 0 {
				t.Fatalf("empty env apps = %#v, want []", payload["apps"])
			}
		})
	}
}

func BenchmarkApplicationsHandler25(b *testing.B) {
	s, _, _ := newBatchTestServer(b)
	ownerID := seedReleaseProcessApps(b, s, "lab", 25)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		w := callApplications(s, "lab", ownerID)
		if w.Code != http.StatusOK {
			b.Fatalf("status %d: %s", w.Code, w.Body.String())
		}
	}
}
