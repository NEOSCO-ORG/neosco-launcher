package hosting

import (
	"archive/zip"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/releases"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func setupReleaseStaticBench(b *testing.B, retain int) (*Host, *state.Store) {
	b.Helper()
	root := b.TempDir()
	db, err := state.Open(filepath.Join(root, "state"), "")
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = db.Close() })
	if err := db.Claim(state.Account{Username: "owner", Salt: []byte{1}, Hash: []byte{2}}); err != nil {
		b.Fatal(err)
	}
	_, owner, err := db.Lookup("owner")
	if err != nil {
		b.Fatal(err)
	}
	if _, err := db.CreateEnvironment("owner", "lab", "Lab"); err != nil {
		b.Fatal(err)
	}
	packagesDir := filepath.Join(db.DataDir(), "packages")
	if err := os.MkdirAll(packagesDir, 0700); err != nil {
		b.Fatal(err)
	}

	if err := db.SetSource("owner", "lab", "store", "https://example.test", "token"); err != nil {
		b.Fatal(err)
	}
	src, _, err := db.SourceCredential("lab", "store")
	if err != nil {
		b.Fatal(err)
	}
	for i := 1; i <= retain; i++ {
		relName := fmt.Sprintf("release-bench-%02d", i)
		relDir := filepath.Join(packagesDir, relName)
		if err := os.MkdirAll(filepath.Join(relDir, "assets"), 0700); err != nil {
			b.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(relDir, "index.html"), []byte(fmt.Sprintf("site %d", i)), 0600); err != nil {
			b.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(relDir, "assets", fmt.Sprintf("app.%08d.js", i)), []byte(fmt.Sprintf("console.log(%d)", i)), 0600); err != nil {
			b.Fatal(err)
		}
		cfg := state.Config{
			Kind: "static",
			Path: relName,
			SPA:  true,
			Release: &state.Release{
				Source:     "store",
				Repository: "test",
				Channel:    "stable",
				Component:  "site",
				Version:    fmt.Sprintf("1.0.%d", i),
				SHA:        fmt.Sprintf("%064d", i),
				Commit:     fmt.Sprintf("%040d", i),
			},
		}
		app := state.Application{
			Environment:     "lab",
			Key:             "site",
			RetainArtifacts: retain,
			Desired:         cfg,
			Active:          &cfg,
		}
		if err := db.Publish(owner, app, src, "install", i == 1); err != nil {
			b.Fatal(err)
		}
		if i == 1 && retain != 3 {
			if _, err := db.SetRetention("owner", "lab", "site", retain); err != nil {
				b.Fatal(err)
			}
		}
	}

	host, err := New(db, "example.test")
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { host.ClosePorts() })
	return host, db
}

func BenchmarkStaticServing(b *testing.B) {
	b.Run("ExternalStaticHit", func(b *testing.B) {
		root := b.TempDir()
		db, err := state.Open(filepath.Join(root, "state"), "")
		if err != nil {
			b.Fatal(err)
		}
		b.Cleanup(func() { _ = db.Close() })
		if _, err := db.CreateEnvironment("owner", "lab", "Lab"); err != nil {
			b.Fatal(err)
		}
		host, err := New(db, "example.test")
		if err != nil {
			b.Fatal(err)
		}
		b.Cleanup(func() { host.ClosePorts() })
		siteDir := filepath.Join(root, "site")
		if err := os.MkdirAll(siteDir, 0700); err != nil {
			b.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(siteDir, "index.html"), []byte("hello external"), 0600); err != nil {
			b.Fatal(err)
		}
		if err := host.Configure("owner", "lab", "site", state.Config{Kind: "static", Path: siteDir, SPA: true}, true); err != nil {
			b.Fatal(err)
		}
		if err := host.Change("owner", "lab", "site", "start"); err != nil {
			b.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodGet, "http://example.test/lab/site/index.html", nil)
		b.ReportAllocs()
		b.ResetTimer()
		for range b.N {
			w := httptest.NewRecorder()
			host.ServeHTTP(w, req)
			if w.Code != http.StatusOK {
				b.Fatalf("status %d", w.Code)
			}
		}
	})

	b.Run("ReleaseStaticHit", func(b *testing.B) {
		host, _ := setupReleaseStaticBench(b, 3)
		req := httptest.NewRequest(http.MethodGet, "http://example.test/lab/site/index.html", nil)
		b.ReportAllocs()
		b.ResetTimer()
		for range b.N {
			w := httptest.NewRecorder()
			host.ServeHTTP(w, req)
			if w.Code != http.StatusOK {
				b.Fatalf("status %d", w.Code)
			}
		}
	})

	b.Run("ReleaseNonVersioned404", func(b *testing.B) {
		host, _ := setupReleaseStaticBench(b, 3)
		req := httptest.NewRequest(http.MethodGet, "http://example.test/lab/site/missing.js", nil)
		b.ReportAllocs()
		b.ResetTimer()
		for range b.N {
			w := httptest.NewRecorder()
			host.ServeHTTP(w, req)
			if w.Code != http.StatusNotFound {
				b.Fatalf("status %d", w.Code)
			}
		}
	})

	b.Run("ReleaseVersioned404_Retain3", func(b *testing.B) {
		host, _ := setupReleaseStaticBench(b, 3)
		req := httptest.NewRequest(http.MethodGet, "http://example.test/lab/site/assets/app.99999999.js", nil)
		b.ReportAllocs()
		b.ResetTimer()
		for range b.N {
			w := httptest.NewRecorder()
			host.ServeHTTP(w, req)
			if w.Code != http.StatusNotFound {
				b.Fatalf("status %d", w.Code)
			}
		}
	})

	b.Run("ReleaseVersioned404_Retain10", func(b *testing.B) {
		host, _ := setupReleaseStaticBench(b, 10)
		req := httptest.NewRequest(http.MethodGet, "http://example.test/lab/site/assets/app.99999999.js", nil)
		b.ReportAllocs()
		b.ResetTimer()
		for range b.N {
			w := httptest.NewRecorder()
			host.ServeHTTP(w, req)
			if w.Code != http.StatusNotFound {
				b.Fatalf("status %d", w.Code)
			}
		}
	})
}

func setupMultiStaticBench(b *testing.B, appCount int) (*Host, []state.Config, []string) {
	b.Helper()
	root := b.TempDir()
	db, err := state.Open(filepath.Join(root, "state"), "")
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = db.Close() })
	if _, err := db.CreateEnvironment("owner", "lab", "Lab"); err != nil {
		b.Fatal(err)
	}
	host, err := New(db, "example.test")
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { host.ClosePorts() })

	cfgs := make([]state.Config, appCount)
	urls := make([]string, appCount)
	for i := range appCount {
		appKey := fmt.Sprintf("site-%d", i)
		siteDir := filepath.Join(root, appKey)
		if err := os.MkdirAll(siteDir, 0700); err != nil {
			b.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(siteDir, "index.html"), []byte(fmt.Sprintf("hello %s", appKey)), 0600); err != nil {
			b.Fatal(err)
		}
		cfg := state.Config{Kind: "static", Path: siteDir, SPA: true}
		if err := host.Configure("owner", "lab", appKey, cfg, true); err != nil {
			b.Fatal(err)
		}
		if err := host.Change("owner", "lab", appKey, "start"); err != nil {
			b.Fatal(err)
		}
		lease, err := host.rootCache.acquire(host, cfg)
		if err != nil {
			b.Fatal(err)
		}
		lease.Release()
		cfgs[i] = cfg
		urls[i] = fmt.Sprintf("http://example.test/lab/%s/index.html", appKey)
	}
	return host, cfgs, urls
}

func BenchmarkStaticRootCacheAcquireReleaseParallel(b *testing.B) {
	b.Run("SingleApp", func(b *testing.B) {
		host, cfgs, _ := setupMultiStaticBench(b, 1)
		cfg := cfgs[0]
		b.ReportAllocs()
		b.ResetTimer()
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				lease, err := host.rootCache.acquire(host, cfg)
				if err != nil {
					b.Errorf("acquire failed: %v", err)
					return
				}
				lease.Release()
			}
		})
	})

	b.Run("MultiApp", func(b *testing.B) {
		host, cfgs, _ := setupMultiStaticBench(b, 8)
		var worker atomic.Int64
		b.ReportAllocs()
		b.ResetTimer()
		b.RunParallel(func(pb *testing.PB) {
			cfg := cfgs[int(worker.Add(1)-1)%len(cfgs)]
			for pb.Next() {
				lease, err := host.rootCache.acquire(host, cfg)
				if err != nil {
					b.Errorf("acquire failed: %v", err)
					return
				}
				lease.Release()
			}
		})
	})
}

func BenchmarkStaticServingParallel(b *testing.B) {
	b.Run("SingleApp", func(b *testing.B) {
		host, _, urls := setupMultiStaticBench(b, 1)
		target := urls[0]
		b.ReportAllocs()
		b.ResetTimer()
		b.RunParallel(func(pb *testing.PB) {
			req := httptest.NewRequest(http.MethodGet, target, nil)
			for pb.Next() {
				w := httptest.NewRecorder()
				host.ServeHTTP(w, req)
				if w.Code != http.StatusOK {
					b.Errorf("status %d", w.Code)
					return
				}
			}
		})
	})

	b.Run("MultiApp", func(b *testing.B) {
		host, _, urls := setupMultiStaticBench(b, 8)
		var worker atomic.Int64
		b.ReportAllocs()
		b.ResetTimer()
		b.RunParallel(func(pb *testing.PB) {
			target := urls[int(worker.Add(1)-1)%len(urls)]
			req := httptest.NewRequest(http.MethodGet, target, nil)
			for pb.Next() {
				w := httptest.NewRecorder()
				host.ServeHTTP(w, req)
				if w.Code != http.StatusOK {
					b.Errorf("status %d", w.Code)
					return
				}
			}
		})
	})
}

func setupReleaseFixture(t *testing.T, releasesFiles []map[string]string) (*Host, *state.Store, state.Identity, []string) {
	t.Helper()
	root := t.TempDir()
	db, err := state.Open(filepath.Join(root, "state"), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Claim(state.Account{Username: "owner", Salt: []byte{1}, Hash: []byte{2}}); err != nil {
		t.Fatal(err)
	}
	_, owner, err := db.Lookup("owner")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateEnvironment("owner", "lab", "Lab"); err != nil {
		t.Fatal(err)
	}
	if err := db.SetSource("owner", "lab", "store", "https://example.test", "token"); err != nil {
		t.Fatal(err)
	}
	src, _, err := db.SourceCredential("lab", "store")
	if err != nil {
		t.Fatal(err)
	}
	packagesDir := filepath.Join(db.DataDir(), "packages")
	if err := os.MkdirAll(packagesDir, 0700); err != nil {
		t.Fatal(err)
	}
	relNames := make([]string, 0, len(releasesFiles))
	for i, files := range releasesFiles {
		n := i + 1
		relName := fmt.Sprintf("release-test-%02d", n)
		relDir := filepath.Join(packagesDir, relName)
		for relPath, content := range files {
			full := filepath.Join(relDir, filepath.FromSlash(relPath))
			if err := os.MkdirAll(filepath.Dir(full), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, []byte(content), 0600); err != nil {
				t.Fatal(err)
			}
		}
		cfg := state.Config{
			Kind: "static",
			Path: relName,
			SPA:  true,
			Release: &state.Release{
				Source:     "store",
				Repository: "test",
				Channel:    "stable",
				Component:  "site",
				Version:    fmt.Sprintf("1.0.%d", n),
				SHA:        fmt.Sprintf("%064d", n),
				Commit:     fmt.Sprintf("%040d", n),
			},
		}
		app := state.Application{
			Environment:     "lab",
			Key:             "site",
			RetainArtifacts: max(3, len(releasesFiles)),
			Desired:         cfg,
			Active:          &cfg,
		}
		if err := db.Publish(owner, app, src, "install", i == 0); err != nil {
			t.Fatal(err)
		}
		if i == 0 && len(releasesFiles) > 3 {
			if _, err := db.SetRetention("owner", "lab", "site", len(releasesFiles)); err != nil {
				t.Fatal(err)
			}
		}
		relNames = append(relNames, relName)
	}
	host, err := New(db, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { host.ClosePorts() })
	return host, db, owner, relNames
}

func TestStaticCacheZeroHistoryQueriesAfterWarmup(t *testing.T) {
	host, _, _, _ := setupReleaseFixture(t, []map[string]string{
		{
			"index.html":              "site 1",
			"assets/app.00000001.js":  "v1",
			"assets/same.12345678.js": "from-v1",
		},
		{
			"index.html":              "site 2",
			"assets/app.00000002.js":  "v2",
			"assets/same.12345678.js": "from-v2",
		},
		{
			"index.html":             "site 3",
			"assets/app.00000003.js": "v3",
		},
	})

	get := func(path string) (int, string) {
		t.Helper()
		w := httptest.NewRecorder()
		host.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://example.test/lab/site/"+path, nil))
		return w.Code, w.Body.String()
	}

	// Active hits and non-versioned 404s must not query SQLite History.
	if code, body := get(""); code != 200 || body != "site 3" {
		t.Fatalf("active hit: %d %q", code, body)
	}
	if code, _ := get("missing.js"); code != 404 {
		t.Fatalf("non-versioned 404: %d", code)
	}
	if got := host.versionedAssets.builds.Load(); got != 0 {
		t.Fatalf("expected 0 history queries before versioned miss, got %d", got)
	}

	// First versioned miss builds the index once.
	if code, _ := get("assets/app.99999999.js"); code != 404 {
		t.Fatalf("missing versioned asset: %d", code)
	}
	if got := host.versionedAssets.builds.Load(); got != 1 {
		t.Fatalf("expected 1 history query on first versioned miss, got %d", got)
	}

	// Subsequent versioned 404s and retained hits must do zero SQLite queries,
	// and newest-first precedence must hold for assets present in multiple retained releases.
	for range 25 {
		if code, _ := get("assets/app.88888888.js"); code != 404 {
			t.Fatalf("missing versioned asset: %d", code)
		}
		if code, body := get("assets/app.00000001.js"); code != 200 || body != "v1" {
			t.Fatalf("retained v1 asset: %d %q", code, body)
		}
		if code, body := get("assets/app.00000002.js"); code != 200 || body != "v2" {
			t.Fatalf("retained v2 asset: %d %q", code, body)
		}
		if code, body := get("assets/same.12345678.js"); code != 200 || body != "from-v2" {
			t.Fatalf("newest-first precedence failed: %d %q", code, body)
		}
	}
	if got := host.versionedAssets.builds.Load(); got != 1 {
		t.Fatalf("expected 0 additional history queries after warm-up, total builds=%d", got)
	}
}

func TestRetainedVersionedAssetsRejectDotfilesAndSymlinks(t *testing.T) {
	host, db, _, relNames := setupReleaseFixture(t, []map[string]string{
		{
			"index.html":                 "site 1",
			"assets/valid.12345678.js":   "ok",
			".dotfile.12345678.js":       "secret-dot",
			".hidden/nested.12345678.js": "secret-dir",
			"realdir/target.12345678.js": "target-content",
		},
		{
			"index.html": "site 2",
		},
	})

	rel1Dir := filepath.Join(db.DataDir(), "packages", relNames[0])
	fileLinkErr := os.Symlink(filepath.Join(rel1Dir, "index.html"), filepath.Join(rel1Dir, "assets", "linked.12345678.js"))
	dirLinkErr := os.Symlink(filepath.Join(rel1Dir, "realdir"), filepath.Join(rel1Dir, "linkdir"))

	get := func(path string) (int, string) {
		t.Helper()
		w := httptest.NewRecorder()
		host.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://example.test/lab/site/"+path, nil))
		return w.Code, w.Body.String()
	}

	if code, body := get("assets/valid.12345678.js"); code != 200 || body != "ok" {
		t.Fatalf("valid retained asset: %d %q", code, body)
	}
	for _, blocked := range []string{".dotfile.12345678.js", ".hidden/nested.12345678.js"} {
		if code, _ := get(blocked); code != 404 {
			t.Fatalf("dotfile %s should return 404, got %d", blocked, code)
		}
	}
	if fileLinkErr == nil {
		if code, _ := get("assets/linked.12345678.js"); code != 404 {
			t.Fatalf("symlinked file should return 404, got %d", code)
		}
	}
	if dirLinkErr == nil {
		if code, _ := get("linkdir/target.12345678.js"); code != 404 {
			t.Fatalf("symlinked directory should return 404, got %d", code)
		}
	}
}

func TestStaticCacheLifecycleInvalidationAndConcurrency(t *testing.T) {
	db, err := state.Open(filepath.Join(t.TempDir(), "private"), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Claim(state.Account{Username: "owner", Salt: []byte{1}, Hash: []byte{2}}); err != nil {
		t.Fatal(err)
	}
	_, owner, err := db.Lookup("owner")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateEnvironment("owner", "lab", "Lab"); err != nil {
		t.Fatal(err)
	}

	packages := map[string][]byte{}
	index := releases.Index{Schema: 1, Channel: "stable", Generated: time.Now().UTC(), Sequence: 1}
	for i := 1; i <= 5; i++ {
		var b bytes.Buffer
		z := zip.NewWriter(&b)
		files := map[string]string{
			"index.html":                  fmt.Sprintf("site %d", i),
			fmt.Sprintf("app.%08d.js", i): fmt.Sprintf("asset %d", i),
		}
		for name, content := range files {
			w, err := z.Create(name)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = w.Write([]byte(content))
		}
		if err := z.Close(); err != nil {
			t.Fatal(err)
		}
		file := fmt.Sprintf("objects/%d.zip", i)
		a := releases.Artifact{
			Kind:      "static",
			Component: "site",
			Version:   fmt.Sprintf("1.0.%d", i),
			Path:      file,
			OS:        "*",
			Arch:      "*",
			Size:      int64(b.Len()),
			SHA:       fmt.Sprintf("%x", sha256.Sum256(b.Bytes())),
		}
		a.Compatibility.Standalone = true
		a.Source.ID = "test"
		a.Source.Ref = "refs/heads/main"
		a.Source.Commit = fmt.Sprintf("%040d", i)
		index.Artifacts = append(index.Artifacts, a)
		packages[file] = b.Bytes()
	}

	token := rand.Text()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		switch r.URL.Path {
		case "/api/v1/repositories":
			_, _ = fmt.Fprint(w, `{"items":[{"key":"test"}],"pagination":{"page":1,"total_pages":1}}`)
		case "/api/v1/repositories/test/download/catalog.json":
			_, _ = fmt.Fprint(w, `{"schemaVersion":1,"channels":["stable"]}`)
		case "/api/v1/repositories/test/download/stable/index.json":
			_ = json.NewEncoder(w).Encode(index)
		default:
			data, ok := packages[strings.TrimPrefix(r.URL.Path, "/api/v1/repositories/test/download/")]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write(data)
		}
	}))
	defer server.Close()

	if err := db.SetSource("owner", "lab", "store", server.URL, token); err != nil {
		t.Fatal(err)
	}
	host, err := New(db, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { host.ClosePorts() })

	deploy := func(i int, create bool, rollback int64) error {
		a := index.Artifacts[i-1]
		return host.Deploy(t.Context(), owner, "lab", Approval{
			App:      "site",
			Create:   create,
			Rollback: rollback,
			Release: state.Release{
				Source:     "store",
				Repository: "test",
				Channel:    "stable",
				Component:  "site",
				Version:    a.Version,
				SHA:        a.SHA,
				Commit:     a.Source.Commit,
			},
		}, server.Client().Transport)
	}
	get := func(path string) (int, string) {
		w := httptest.NewRecorder()
		host.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://example.test/lab/site/"+path, nil))
		return w.Code, w.Body.String()
	}

	if err := deploy(1, true, 0); err != nil {
		t.Fatal(err)
	}
	history1, err := db.History("lab", "site")
	if err != nil || len(history1) != 1 {
		t.Fatal("missing initial history")
	}
	if err := deploy(2, false, 0); err != nil {
		t.Fatal(err)
	}
	// Warm the versioned-asset cache on release 2.
	if code, body := get("app.00000001.js"); code != 200 || body != "asset 1" {
		t.Fatalf("retained asset 1: %d %q", code, body)
	}
	buildsAfterWarm := host.versionedAssets.builds.Load()
	if buildsAfterWarm != 1 {
		t.Fatalf("expected 1 build, got %d", buildsAfterWarm)
	}

	// Rollback to v1 must invalidate the cache and retain v2's asset.
	if err := deploy(1, false, history1[0].ID); err != nil {
		t.Fatal(err)
	}
	if code, body := get(""); code != 200 || body != "site 1" {
		t.Fatalf("rollback active: %d %q", code, body)
	}
	if code, body := get("app.00000002.js"); code != 200 || body != "asset 2" {
		t.Fatalf("retained asset 2 after rollback: %d %q", code, body)
	}
	if got := host.versionedAssets.builds.Load(); got != 2 {
		t.Fatalf("expected rebuild after rollback, got %d", got)
	}

	// Concurrent traffic while deploying v3, v4, v5 and reducing retention.
	stopReaders := make(chan struct{})
	var badStatus atomic.Int64
	var firstBad atomic.Value
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			paths := []string{"", "runtime-config.json", "app.00000001.js", "app.00000002.js", "app.00000003.js", "app.99999999.js"}
			for i := 0; ; i++ {
				select {
				case <-stopReaders:
					return
				default:
				}
				p := paths[i%len(paths)]
				code, _ := get(p)
				if code != http.StatusOK && code != http.StatusNotFound {
					if badStatus.Add(1) == 1 {
						firstBad.Store(fmt.Sprintf("path=%q code=%d", p, code))
					}
				}
			}
		}()
	}
	for _, v := range []int{3, 4, 5} {
		if err := deploy(v, false, 0); err != nil {
			close(stopReaders)
			wg.Wait()
			t.Fatalf("deploy %d: %v", v, err)
		}
	}
	if err := host.SetRetention("owner", "lab", "site", 1); err != nil {
		close(stopReaders)
		wg.Wait()
		t.Fatalf("SetRetention: %v", err)
	}
	close(stopReaders)
	wg.Wait()
	if bad := badStatus.Load(); bad != 0 {
		t.Fatalf("unexpected HTTP status during concurrent deploy/retention: %d (first: %v)", bad, firstBad.Load())
	}

	// After SetRetention(1), only v5 remains; v4's asset must 404.
	if code, body := get(""); code != 200 || body != "site 5" {
		t.Fatalf("active v5: %d %q", code, body)
	}
	if code, _ := get("app.00000004.js"); code != 404 {
		t.Fatalf("pruned v4 asset should return 404, got %d", code)
	}

	// DeleteApplication must evict cache entries and remove remaining package directories.
	if err := host.DeleteApplication("owner", "lab", "site", true); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(filepath.Join(db.DataDir(), "packages"))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected all packages removed after DeleteApplication, got %d", len(entries))
	}

	// DeleteEnvironment must succeed cleanly.
	if err := host.DeleteEnvironment("owner", "lab", true); err != nil {
		t.Fatal(err)
	}
}

func TestRemoveArtifactWaitsForActiveRootLease(t *testing.T) {
	host, db, _, relNames := setupReleaseFixture(t, []map[string]string{
		{"index.html": "site 1"},
		{"index.html": "site 2"},
	})
	rel1Cfg := state.Config{
		Kind:    "static",
		Path:    relNames[0],
		Release: &state.Release{Version: "1.0.1"},
	}
	lease, err := host.acquireSiteRoot(rel1Cfg)
	if err != nil {
		t.Fatal(err)
	}

	done := make(chan struct{})
	go func() {
		host.removeArtifact(rel1Cfg, nil)
		close(done)
	}()

	select {
	case <-done:
		t.Fatal("removeArtifact returned while root lease was still held")
	case <-time.After(50 * time.Millisecond):
	}

	// Directory must still exist while lease is held.
	if _, err := os.Stat(filepath.Join(db.DataDir(), "packages", relNames[0])); err != nil {
		t.Fatalf("package directory removed before lease released: %v", err)
	}

	lease.Release()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("removeArtifact did not complete after lease released")
	}
	if _, err := os.Stat(filepath.Join(db.DataDir(), "packages", relNames[0])); !os.IsNotExist(err) {
		t.Fatalf("expected package directory removed after lease release, err=%v", err)
	}
}

func TestHostReadyRemainsUncached(t *testing.T) {
	root := t.TempDir()
	db, err := state.Open(filepath.Join(root, "state"), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.CreateEnvironment("owner", "lab", "Lab"); err != nil {
		t.Fatal(err)
	}
	host, err := New(db, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { host.ClosePorts() })

	siteDir := filepath.Join(root, "site")
	if err := os.MkdirAll(siteDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(siteDir, "index.html"), []byte("hello"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := state.Config{Kind: "static", Path: siteDir, SPA: true}
	if err := host.Configure("owner", "lab", "site", cfg, true); err != nil {
		t.Fatal(err)
	}
	if err := host.Change("owner", "lab", "site", "start"); err != nil {
		t.Fatal(err)
	}
	// Warm the root cache.
	w := httptest.NewRecorder()
	host.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://example.test/lab/site/", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	apps, err := db.Applications("lab")
	if err != nil || len(apps) != 1 {
		t.Fatalf("expected 1 app, err=%v", err)
	}
	if !host.Healthy(apps[0]) {
		t.Fatal("expected app healthy before removal")
	}

	// Remove index.html on disk; Healthy (via Host.ready) must detect it immediately.
	if err := os.Remove(filepath.Join(siteDir, "index.html")); err != nil {
		t.Fatal(err)
	}
	if host.Healthy(apps[0]) {
		t.Fatal("expected Healthy to return false after index.html removed")
	}
}

func TestStaticCacheClosedOnStoreClose(t *testing.T) {
	root := t.TempDir()
	db, err := state.Open(filepath.Join(root, "state"), "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateEnvironment("owner", "lab", "Lab"); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	host, err := New(db, "example.test")
	if err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	siteDir := filepath.Join(root, "site")
	if err := os.MkdirAll(siteDir, 0700); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(siteDir, "index.html"), []byte("hello"), 0600); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	if err := host.Configure("owner", "lab", "site", state.Config{Kind: "static", Path: siteDir, SPA: true}, true); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	if err := host.Change("owner", "lab", "site", "start"); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	host.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://example.test/lab/site/", nil))
	if w.Code != http.StatusOK {
		_ = db.Close()
		t.Fatalf("expected 200, got %d", w.Code)
	}

	// Simulate existing tests that call db.Close() without calling host.ClosePorts().
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	host.rootCache.mu.Lock()
	openEntries := len(host.rootCache.entries)
	drainingEntries := len(host.rootCache.draining)
	host.rootCache.mu.Unlock()
	if openEntries != 0 || drainingEntries != 0 {
		t.Fatalf("expected all cached *os.Root handles closed on db.Close(), got entries=%d draining=%d", openEntries, drainingEntries)
	}
}

func TestRemoveArtifactBlocksConcurrentAcquireAndScan(t *testing.T) {
	host, _, _, relNames := setupReleaseFixture(t, []map[string]string{
		{"index.html": "site 1"},
		{"index.html": "site 2"},
	})
	rel1Cfg := state.Config{
		Kind:    "static",
		Path:    relNames[0],
		Release: &state.Release{Version: "1.0.1"},
	}

	// Acquire a scan lease and verify beginRemove waits until it is released.
	scanLease, err := host.rootCache.acquireForScan(host, rel1Cfg)
	if err != nil {
		t.Fatal(err)
	}
	removed := make(chan func(), 1)
	go func() {
		removed <- host.rootCache.beginRemove(rootKey(rel1Cfg))
	}()

	select {
	case <-removed:
		t.Fatal("beginRemove returned while scan lease was still held")
	case <-time.After(50 * time.Millisecond):
	}

	// While removal is pending, concurrent acquire and acquireForScan must be rejected.
	if _, err := host.acquireSiteRoot(rel1Cfg); !os.IsNotExist(err) {
		t.Fatalf("expected ErrNotExist from acquireSiteRoot during removal, got %v", err)
	}
	if _, err := host.rootCache.acquireForScan(host, rel1Cfg); !os.IsNotExist(err) {
		t.Fatalf("expected ErrNotExist from acquireForScan during removal, got %v", err)
	}

	scanLease.Release()
	var endRemove func()
	select {
	case endRemove = <-removed:
	case <-time.After(2 * time.Second):
		t.Fatal("beginRemove did not return after scan lease released")
	}

	// While removal is active (before endRemove), acquire must remain blocked.
	if _, err := host.acquireSiteRoot(rel1Cfg); !os.IsNotExist(err) {
		t.Fatalf("expected ErrNotExist while removal active, got %v", err)
	}
	endRemove()
}

func TestStaticRetriesOnSupersededPrunedRelease(t *testing.T) {
	host, db, _, relNames := setupReleaseFixture(t, []map[string]string{
		{"index.html": "release 1"},
		{"index.html": "release 2"},
	})
	staleCfg := state.Config{
		Kind:    "static",
		Path:    relNames[0],
		Release: &state.Release{Version: "1.0.1"},
	}
	activeCfg := state.Config{
		Kind:    "static",
		Path:    relNames[1],
		Release: &state.Release{Version: "1.0.2"},
	}
	staleApp := state.Application{
		Environment: "lab",
		Key:         "site",
		Active:      &staleCfg,
	}
	activeApp := state.Application{
		Environment: "lab",
		Key:         "site",
		Active:      &activeCfg,
	}

	// Simulate deploy switching routes to release 2 and retention pruning release 1.
	host.routesMu.Lock()
	host.routes[activeApp.Prefix()] = activeApp
	host.routesMu.Unlock()
	if err := os.RemoveAll(filepath.Join(db.DataDir(), "packages", relNames[0])); err != nil {
		t.Fatal(err)
	}

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "http://example.test/lab/site/", nil)
	host.static(w, r, staleApp, "", "/lab/site/", "")
	if w.Code != http.StatusOK || w.Body.String() != "release 2" {
		t.Fatalf("expected retry to serve release 2 (200), got %d %q", w.Code, w.Body.String())
	}

	// If the current active release directory is genuinely missing, still return 503.
	host.rootCache.evict(rootKey(activeCfg), true)
	if err := os.RemoveAll(filepath.Join(db.DataDir(), "packages", relNames[1])); err != nil {
		t.Fatal(err)
	}
	w2 := httptest.NewRecorder()
	r2 := httptest.NewRequest(http.MethodGet, "http://example.test/lab/site/", nil)
	host.static(w2, r2, activeApp, "", "/lab/site/", "")
	if w2.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 for missing active release, got %d %q", w2.Code, w2.Body.String())
	}
}

func TestStaticCacheWarmHitAndReleaseAreLockFree(t *testing.T) {
	root := t.TempDir()
	db, err := state.Open(filepath.Join(root, "state"), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	host, err := New(db, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { host.ClosePorts() })

	siteDir := filepath.Join(root, "site")
	if err := os.MkdirAll(siteDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(siteDir, "index.html"), []byte("hello"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := state.Config{Kind: "static", Path: siteDir, SPA: true}

	// Warm the cache entry.
	warmLease, err := host.rootCache.acquire(host, cfg)
	if err != nil {
		t.Fatal(err)
	}
	warmLease.Release()

	// Hold c.mu exclusively; warm acquire and non-evicted Release must complete without touching c.mu.
	host.rootCache.mu.Lock()
	done := make(chan error, 1)
	go func() {
		lease, err := host.rootCache.acquire(host, cfg)
		if err != nil {
			done <- err
			return
		}
		if _, err := lease.Root().Stat("index.html"); err != nil {
			lease.Release()
			done <- err
			return
		}
		lease.Release()
		done <- nil
	}()

	select {
	case err := <-done:
		host.rootCache.mu.Unlock()
		if err != nil {
			t.Fatalf("warm acquire/release failed while c.mu held: %v", err)
		}
	case <-time.After(2 * time.Second):
		host.rootCache.mu.Unlock()
		t.Fatal("warm acquire or non-evicted release blocked on c.mu")
	}
}

func TestStaticCacheEvictWaitAndCloseAllDrain(t *testing.T) {
	root := t.TempDir()
	db, err := state.Open(filepath.Join(root, "state"), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	host, err := New(db, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { host.ClosePorts() })

	makeSite := func(name string) state.Config {
		dir := filepath.Join(root, name)
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte(name), 0600); err != nil {
			t.Fatal(err)
		}
		return state.Config{Kind: "static", Path: dir, SPA: true}
	}

	cfg1 := makeSite("site-1")
	cfg2 := makeSite("site-2")

	// evict(wait=true) must block until active lease drains.
	lease1, err := host.rootCache.acquire(host, cfg1)
	if err != nil {
		t.Fatal(err)
	}
	evictDone := make(chan struct{})
	go func() {
		host.rootCache.evict(rootKey(cfg1), true)
		close(evictDone)
	}()
	select {
	case <-evictDone:
		t.Fatal("evict(wait=true) returned while lease was still held")
	case <-time.After(50 * time.Millisecond):
	}
	if _, err := lease1.Root().Stat("index.html"); err != nil {
		t.Fatalf("leased root invalid before release: %v", err)
	}
	lease1.Release()
	select {
	case <-evictDone:
	case <-time.After(2 * time.Second):
		t.Fatal("evict(wait=true) did not unblock after lease release")
	}

	// closeAll closes idle entries immediately and drains active ones on release.
	idleLease, err := host.rootCache.acquire(host, cfg1)
	if err != nil {
		t.Fatal(err)
	}
	idleRoot := idleLease.Root()
	idleLease.Release()

	activeLease, err := host.rootCache.acquire(host, cfg2)
	if err != nil {
		t.Fatal(err)
	}
	activeRoot := activeLease.Root()

	host.rootCache.closeAll()

	// Idle root must be closed immediately; active root must remain usable until released.
	if _, err := idleRoot.Stat("index.html"); err == nil {
		t.Fatal("expected idle root to be closed immediately by closeAll")
	}
	if _, err := activeRoot.Stat("index.html"); err != nil {
		t.Fatalf("expected active root to remain open until lease release: %v", err)
	}
	activeLease.Release()
	if _, err := activeRoot.Stat("index.html"); err == nil {
		t.Fatal("expected active root to be closed after final lease release")
	}

	host.rootCache.mu.Lock()
	entriesLen := len(host.rootCache.entries)
	drainingLen := len(host.rootCache.draining)
	snap := host.rootCache.snapshot.Load()
	host.rootCache.mu.Unlock()
	if entriesLen != 0 || drainingLen != 0 || snap != nil {
		t.Fatalf("expected clean cache after closeAll+drain, got entries=%d draining=%d snap=%v", entriesLen, drainingLen, snap)
	}
}

func TestStaticCacheConcurrentStress(t *testing.T) {
	root := t.TempDir()
	db, err := state.Open(filepath.Join(root, "state"), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	host, err := New(db, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { host.ClosePorts() })

	const numKeys = 4
	cfgs := make([]state.Config, numKeys)
	for i := range numKeys {
		dir := filepath.Join(root, fmt.Sprintf("stress-%d", i))
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte(fmt.Sprintf("ok-%d", i)), 0600); err != nil {
			t.Fatal(err)
		}
		cfgs[i] = state.Config{Kind: "static", Path: dir, SPA: true}
	}

	stop := make(chan struct{})
	var errCount atomic.Int64
	var firstErr atomic.Value
	recordErr := func(err error) {
		if errCount.Add(1) == 1 {
			firstErr.Store(err.Error())
		}
	}

	var wg sync.WaitGroup

	// Concurrent acquire + Read + Release workers.
	for w := range 6 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				cfg := cfgs[(id+i)%numKeys]
				lease, err := host.rootCache.acquire(host, cfg)
				if err != nil {
					if !os.IsNotExist(err) {
						recordErr(fmt.Errorf("acquire unexpected err: %w", err))
					}
					continue
				}
				if _, err := lease.Root().Stat("index.html"); err != nil {
					recordErr(fmt.Errorf("leased root stat failed (closed while held?): %w", err))
				}
				lease.Release()
			}
		}(w)
	}

	// Concurrent acquireForScan + Read + Release workers.
	for w := range 2 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				cfg := cfgs[(id+i)%numKeys]
				lease, err := host.rootCache.acquireForScan(host, cfg)
				if err != nil {
					if !os.IsNotExist(err) {
						recordErr(fmt.Errorf("acquireForScan unexpected err: %w", err))
					}
					continue
				}
				if _, err := lease.Root().Stat("index.html"); err != nil {
					recordErr(fmt.Errorf("scan leased root stat failed: %w", err))
				}
				lease.Release()
			}
		}(w)
	}

	// Concurrent evict (wait=false and wait=true) worker.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			k := rootKey(cfgs[i%numKeys])
			host.rootCache.evict(k, i%2 == 0)
		}
	}()

	// Concurrent beginRemove + verify ErrNotExist + endRemove worker.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			cfg := cfgs[i%numKeys]
			k := rootKey(cfg)
			end := host.rootCache.beginRemove(k)
			if _, err := host.rootCache.acquire(host, cfg); !os.IsNotExist(err) {
				recordErr(fmt.Errorf("expected ErrNotExist during beginRemove, got %v", err))
			}
			if _, err := host.rootCache.acquireForScan(host, cfg); !os.IsNotExist(err) {
				recordErr(fmt.Errorf("expected ErrNotExist from acquireForScan during beginRemove, got %v", err))
			}
			end()
		}
	}()

	time.Sleep(500 * time.Millisecond)
	close(stop)
	wg.Wait()

	if n := errCount.Load(); n != 0 {
		t.Fatalf("stress test recorded %d errors (first: %v)", n, firstErr.Load())
	}

	host.rootCache.closeAll()
	host.rootCache.mu.Lock()
	entriesLen := len(host.rootCache.entries)
	drainingLen := len(host.rootCache.draining)
	openingLen := len(host.rootCache.opening)
	removingLen := len(host.rootCache.removing)
	snap := host.rootCache.snapshot.Load()
	host.rootCache.mu.Unlock()
	if entriesLen != 0 || drainingLen != 0 || openingLen != 0 || removingLen != 0 || snap != nil {
		t.Fatalf("unexpected residual cache state: entries=%d draining=%d opening=%d removing=%d snap=%v",
			entriesLen, drainingLen, openingLen, removingLen, snap)
	}
}
