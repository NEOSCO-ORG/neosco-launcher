package hosting

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func setupHungProcessApps(tb testing.TB, count int) (*Host, *state.Store, []state.Application) {
	tb.Helper()
	db, err := state.Open(filepath.Join(tb.TempDir(), "state"), "")
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { db.Close() })
	if _, err := db.CreateEnvironment("owner", "lab", "Lab"); err != nil {
		tb.Fatal(err)
	}
	baseProc, err := identify(os.Getpid())
	if err != nil {
		tb.Fatal(err)
	}
	stop := make(chan struct{})
	servers := make([]*httptest.Server, count)
	tb.Cleanup(func() {
		close(stop)
		for _, srv := range servers {
			if srv != nil {
				srv.Close()
			}
		}
	})

	apps := make([]state.Application, 0, count)
	for i := range count {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-stop:
			}
		}))
		servers[i] = srv
		key := fmt.Sprintf("hung-%d", i+1)
		p := baseProc
		p.Port = srv.Listener.Addr().(*net.TCPAddr).Port
		cfg := state.Config{Kind: "process", Path: p.Executable, Probe: "http", Health: "/health"}
		if err := db.ConfigureApp("owner", "lab", key, cfg, true); err != nil {
			tb.Fatal(err)
		}
		a := state.Application{Environment: "lab", Key: key, Desired: cfg, Active: &cfg, Process: p}
		if err := db.Transition("owner", a, "start"); err != nil {
			tb.Fatal(err)
		}
		apps = append(apps, a)
	}
	h, err := New(db, "example.test")
	if err != nil {
		tb.Fatal(err)
	}
	return h, db, apps
}

func TestHealthyBatchSemanticsAndNoFailureIncrement(t *testing.T) {
	db, err := state.Open(filepath.Join(t.TempDir(), "state"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.CreateEnvironment("owner", "lab", "Lab"); err != nil {
		t.Fatal(err)
	}
	h, err := New(db, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	baseProc, err := identify(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	defer okSrv.Close()
	badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(503) }))
	defer badSrv.Close()

	okProc := baseProc
	okProc.Port = okSrv.Listener.Addr().(*net.TCPAddr).Port
	badProc := baseProc
	badProc.Port = badSrv.Listener.Addr().(*net.TCPAddr).Port

	goodDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(goodDir, "index.html"), []byte("ok"), 0600); err != nil {
		t.Fatal(err)
	}
	emptyDir := t.TempDir()

	okCfg := state.Config{Kind: "process", Path: baseProc.Executable, Probe: "http", Health: "/health", APIVersion: "v1"}
	badCfg := state.Config{Kind: "process", Path: baseProc.Executable, Probe: "http", Health: "/health"}
	staticOKCfg := state.Config{Kind: "static", Path: goodDir}
	staticMissingCfg := state.Config{Kind: "static", Path: emptyDir}
	linkedOKCfg := state.Config{Kind: "static", Path: goodDir, APIApp: "api-ok", APIVersion: "v1"}
	linkedBadVerCfg := state.Config{Kind: "static", Path: goodDir, APIApp: "api-ok", APIVersion: "v2"}
	linkedBadProvCfg := state.Config{Kind: "static", Path: goodDir, APIApp: "api-bad"}

	apiOK := state.Application{Environment: "lab", Key: "api-ok", Active: &okCfg, Process: okProc}
	apiBad := state.Application{Environment: "lab", Key: "api-bad", Active: &badCfg, Process: badProc}
	stoppingApp := state.Application{Environment: "lab", Key: "stopping", Active: &okCfg, Process: okProc, Stopping: true}
	inactiveApp := state.Application{Environment: "lab", Key: "inactive", Desired: okCfg}
	staticOK := state.Application{Environment: "lab", Key: "static-ok", Active: &staticOKCfg}
	staticMissing := state.Application{Environment: "lab", Key: "static-missing", Active: &staticMissingCfg}
	linkedOK := state.Application{Environment: "lab", Key: "linked-ok", Active: &linkedOKCfg}
	linkedBadVer := state.Application{Environment: "lab", Key: "linked-bad-ver", Active: &linkedBadVerCfg}
	linkedBadProv := state.Application{Environment: "lab", Key: "linked-bad-prov", Active: &linkedBadProvCfg}

	h.routesMu.Lock()
	h.routes[apiOK.Prefix()] = apiOK
	h.routes[apiBad.Prefix()] = apiBad
	h.routesMu.Unlock()

	apps := []state.Application{apiOK, apiBad, stoppingApp, inactiveApp, staticOK, staticMissing, linkedOK, linkedBadVer, linkedBadProv}
	got := h.HealthyBatch(t.Context(), apps)
	for _, a := range apps {
		want := h.Healthy(a)
		if got[a.Prefix()] != want {
			t.Fatalf("HealthyBatch mismatch for %s: got %v, want %v", a.Prefix(), got[a.Prefix()], want)
		}
	}
	if _, recorded := h.failures.Load(apiBad.Prefix()); recorded {
		t.Fatal("HealthyBatch must not increment h.failures")
	}

	// Empty Address must report all apps unhealthy.
	h.Address = ""
	gotEmpty := h.HealthyBatch(t.Context(), apps)
	for _, a := range apps {
		if gotEmpty[a.Prefix()] {
			t.Fatalf("expected false for %s when Address is empty", a.Prefix())
		}
	}
}

func TestHealthyBatchDeduplicatesAPIAppProbes(t *testing.T) {
	db, err := state.Open(filepath.Join(t.TempDir(), "state"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.CreateEnvironment("owner", "lab", "Lab"); err != nil {
		t.Fatal(err)
	}
	h, err := New(db, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	baseProc, err := identify(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(200)
	}))
	defer srv.Close()

	baseProc.Port = srv.Listener.Addr().(*net.TCPAddr).Port
	providerCfg := state.Config{Kind: "process", Path: baseProc.Executable, Probe: "http", Health: "/health", APIVersion: "v1"}
	provider := state.Application{Environment: "lab", Key: "shared-api", Active: &providerCfg, Process: baseProc}
	h.routesMu.Lock()
	h.routes[provider.Prefix()] = provider
	h.routesMu.Unlock()

	siteDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(siteDir, "index.html"), []byte("site"), 0600); err != nil {
		t.Fatal(err)
	}

	batch := []state.Application{provider}
	for i := range 4 {
		cfg := state.Config{Kind: "static", Path: siteDir, APIApp: "shared-api", APIVersion: "v1"}
		batch = append(batch, state.Application{
			Environment: "lab",
			Key:         fmt.Sprintf("site-%d", i+1),
			Active:      &cfg,
		})
	}

	got := h.HealthyBatch(t.Context(), batch)
	if n := hits.Load(); n != 1 {
		t.Fatalf("expected exactly 1 probe to shared APIApp provider, got %d", n)
	}
	for _, a := range batch {
		if !got[a.Prefix()] {
			t.Fatalf("expected %s to be healthy", a.Prefix())
		}
	}
}

func TestHealthyBatchRespectsContextCancellation(t *testing.T) {
	h, _, apps := setupHungProcessApps(t, 2)
	ctx, cancel := context.WithTimeout(t.Context(), 80*time.Millisecond)
	defer cancel()

	start := time.Now()
	got := h.HealthyBatch(ctx, apps)
	elapsed := time.Since(start)
	if elapsed >= 350*time.Millisecond {
		t.Fatalf("HealthyBatch ignored context cancellation: took %v", elapsed)
	}
	for _, a := range apps {
		if got[a.Prefix()] {
			t.Fatalf("expected cancelled probe for %s to report unhealthy", a.Prefix())
		}
	}
}

func TestParallelHealthProbesHosting(t *testing.T) {
	h, db, apps := setupHungProcessApps(t, 6)
	appRefs := make([]string, len(apps))
	for i, a := range apps {
		appRefs[i] = a.Environment + "/" + a.Key
	}
	if err := db.SaveStatus("owner", state.StatusUpdate{
		Enabled:      true,
		Title:        "Status",
		Environments: []string{"lab"},
		Applications: appRefs,
	}); err != nil {
		t.Fatal(err)
	}
	view, err := db.Status()
	if err != nil {
		t.Fatal(err)
	}

	t.Run("publicStatusView", func(t *testing.T) {
		start := time.Now()
		page, err := h.publicStatusView(t.Context(), view)
		elapsed := time.Since(start)
		if err != nil {
			t.Fatal(err)
		}
		if len(page.Environments) != 1 || len(page.Environments[0].Apps) != 6 || page.Environments[0].Status != "degraded" {
			t.Fatalf("unexpected status page: %+v", page)
		}
		if elapsed >= 1500*time.Millisecond {
			t.Fatalf("publicStatusView probed sequentially: took %v for 6 hung apps", elapsed)
		}
		t.Logf("publicStatusView with 6 hung apps took %v", elapsed)
	})

	t.Run("supervise", func(t *testing.T) {
		start := time.Now()
		h.supervise(t.Context(), time.Now())
		elapsed := time.Since(start)
		if elapsed >= 1500*time.Millisecond {
			t.Fatalf("supervise probed sequentially: took %v for 6 hung apps", elapsed)
		}
		for _, a := range apps {
			if _, ok := h.failures.Load(a.Prefix()); !ok {
				t.Fatalf("expected supervision failure streak recorded for %s", a.Prefix())
			}
		}
		t.Logf("supervise with 6 hung apps took %v", elapsed)
	})

	t.Run("finishDue", func(t *testing.T) {
		now := time.Now()
		if err := h.Schedule("owner", "lab", []string{""}, now.Add(-time.Minute).Unix(), now.Add(time.Minute).Unix()); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		if err := h.finishDue(t.Context(), now.Add(2*time.Minute)); err != nil {
			t.Fatal(err)
		}
		elapsed := time.Since(start)
		if elapsed >= 1500*time.Millisecond {
			t.Fatalf("finishDue probed sequentially: took %v for 6 hung apps", elapsed)
		}
		windows := h.Windows("lab")
		if len(windows) != 6 {
			t.Fatalf("expected 6 waiting windows, got %+v", windows)
		}
		for _, w := range windows {
			if !w.Waiting {
				t.Fatalf("expected window %+v to enter waiting state", w)
			}
		}
		t.Logf("finishDue with 6 hung apps took %v", elapsed)
	})
}

func TestWindowProbesDoNotBlockHostMutex(t *testing.T) {
	db, err := state.Open(filepath.Join(t.TempDir(), "state"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.CreateEnvironment("owner", "lab", "Lab"); err != nil {
		t.Fatal(err)
	}
	baseProc, err := identify(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}

	probeStarted := make(chan struct{}, 2)
	releaseProbe := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case probeStarted <- struct{}{}:
		default:
		}
		select {
		case <-releaseProbe:
			w.WriteHeader(200)
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()

	p := baseProc
	p.Port = srv.Listener.Addr().(*net.TCPAddr).Port
	cfg := state.Config{Kind: "process", Path: p.Executable, Probe: "http", Health: "/health"}
	if err := db.ConfigureApp("owner", "lab", "slow", cfg, true); err != nil {
		t.Fatal(err)
	}
	a := state.Application{Environment: "lab", Key: "slow", Desired: cfg, Active: &cfg, Process: p}
	if err := db.Transition("owner", a, "start"); err != nil {
		t.Fatal(err)
	}
	h, err := New(db, "example.test")
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	// 1. Verify finishDue does not hold h.windowsMu while probing.
	if err := h.Schedule("owner", "lab", []string{"slow"}, now.Add(-time.Minute).Unix(), now.Add(time.Minute).Unix()); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- h.finishDue(t.Context(), now.Add(2*time.Minute))
	}()
	select {
	case <-probeStarted:
	case <-time.After(time.Second):
		t.Fatal("finishDue did not start health probe")
	}
	if !h.windowsMu.TryLock() {
		close(releaseProbe)
		t.Fatal("finishDue held h.windowsMu during health probe")
	}
	h.windowsMu.Unlock()
	close(releaseProbe)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if len(h.Windows("lab")) != 0 {
		t.Fatalf("expected due window to finish, got %+v", h.Windows("lab"))
	}

	// 2. Verify CancelWindow does not hold h.windowsMu while probing.
	releaseProbe = make(chan struct{})
	if err := h.Schedule("owner", "lab", []string{"slow"}, now.Add(-time.Minute).Unix(), now.Add(time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	winID := h.Windows("lab")[0].ID
	go func() {
		done <- h.CancelWindow("owner", "lab", winID, false)
	}()
	select {
	case <-probeStarted:
	case <-time.After(time.Second):
		t.Fatal("CancelWindow did not start health probe")
	}
	if !h.windowsMu.TryLock() {
		close(releaseProbe)
		t.Fatal("CancelWindow held h.windowsMu during health probe")
	}
	h.windowsMu.Unlock()
	close(releaseProbe)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if len(h.Windows("lab")) != 0 {
		t.Fatalf("expected cancelled window to be removed, got %+v", h.Windows("lab"))
	}
}

func BenchmarkPublicStatusViewHung(b *testing.B) {
	h, db, apps := setupHungProcessApps(b, 6)
	appRefs := make([]string, len(apps))
	for i, a := range apps {
		appRefs[i] = a.Environment + "/" + a.Key
	}
	if err := db.SaveStatus("owner", state.StatusUpdate{
		Enabled:      true,
		Title:        "Status",
		Environments: []string{"lab"},
		Applications: appRefs,
	}); err != nil {
		b.Fatal(err)
	}
	view, err := db.Status()
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for b.Loop() {
		if _, err := h.publicStatusView(b.Context(), view); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSuperviseHung(b *testing.B) {
	h, _, _ := setupHungProcessApps(b, 6)
	b.ResetTimer()
	for b.Loop() {
		h.supervise(b.Context(), time.Now())
	}
}

func BenchmarkFinishDueHung(b *testing.B) {
	h, _, _ := setupHungProcessApps(b, 6)
	now := time.Now()
	if err := h.Schedule("owner", "lab", []string{""}, now.Add(-time.Minute).Unix(), now.Add(time.Minute).Unix()); err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for b.Loop() {
		if err := h.finishDue(b.Context(), now.Add(2*time.Minute)); err != nil {
			b.Fatal(err)
		}
	}
}
