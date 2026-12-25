package hosting

import (
	"archive/zip"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/releases"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func buildStaticZip(t *testing.T, body string) []byte {
	t.Helper()
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	w, err := z.Create("index.html")
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprint(w, body)
	if err = z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func buildProcessZip(t *testing.T) []byte {
	t.Helper()
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	w, err := z.Create("app.txt")
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprint(w, "release payload")
	if err = z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// TestConcurrentOperationsDuringBlockedDeployAndLaunch verifies that while
// Application A is blocked inside Deploy staging (client.Stage) or launchCtx
// readiness polling, unrelated operations (Change, Configure, InspectDefaults,
// SaveShared, and supervise crash recovery) for Application B in the same or
// another environment succeed without ErrBusy.
func TestConcurrentOperationsDuringBlockedDeployAndLaunch(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	db, err := state.Open(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err = db.Claim(state.Account{Username: "owner", Salt: []byte{1}, Hash: []byte{2}}); err != nil {
		t.Fatal(err)
	}
	_, owner, err := db.Lookup("owner")
	if err != nil {
		t.Fatal(err)
	}
	env1 := startupEnv(t, db)
	env2 := startupEnv(t, db)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stopAllTestProcesses(t, db) })

	// Synthetic release server with a gate on "objects/slow.zip" to block App A in client.Stage.
	staticZip := buildStaticZip(t, "hello-a")
	procZip := buildProcessZip(t)
	staticArt := releases.Artifact{
		Kind: "static", Component: "site-a", Version: "1.0.0",
		Path: "objects/slow.zip", OS: "*", Arch: "*",
		Size: int64(len(staticZip)), SHA: fmt.Sprintf("%x", sha256.Sum256(staticZip)),
	}
	staticArt.Compatibility.Standalone = true
	staticArt.Source.ID = "test"
	staticArt.Source.Ref = "refs/heads/main"
	staticArt.Source.Commit = "0000000000000000000000000000000000000001"

	procArt := releases.Artifact{
		Kind: "process", Component: "svc-b", Version: "1.0.0",
		Path: "objects/proc.zip", OS: runtime.GOOS, Arch: runtime.GOARCH,
		Size: int64(len(procZip)), SHA: fmt.Sprintf("%x", sha256.Sum256(procZip)),
	}
	procArt.Compatibility.Standalone = true
	procArt.Source.ID = "test"
	procArt.Source.Ref = "refs/heads/main"
	procArt.Source.Commit = "0000000000000000000000000000000000000002"

	index := releases.Index{
		Schema: 1, Channel: "stable", Generated: time.Now().UTC(), Sequence: 1,
		Artifacts: []releases.Artifact{staticArt, procArt},
	}

	token := rand.Text()
	stageEntered := make(chan struct{})
	releaseStage := make(chan struct{})
	var stageOnce sync.Once
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(403)
			return
		}
		switch r.URL.Path {
		case "/api/v1/repositories":
			fmt.Fprint(w, `{"items":[{"key":"test"}],"pagination":{"page":1,"total_pages":1}}`)
		case "/api/v1/repositories/test/download/catalog.json":
			fmt.Fprint(w, `{"schemaVersion":1,"channels":["stable"]}`)
		case "/api/v1/repositories/test/download/stable/index.json":
			json.NewEncoder(w).Encode(index)
		case "/api/v1/repositories/test/download/objects/slow.zip":
			stageOnce.Do(func() { close(stageEntered) })
			<-releaseStage
			w.Write(staticZip)
		case "/api/v1/repositories/test/download/objects/proc.zip":
			w.Write(procZip)
		default:
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	if err = db.SetSource("owner", env1, "store", server.URL, token); err != nil {
		t.Fatal(err)
	}

	h, err := New(db, "example.test")
	if err != nil {
		t.Fatal(err)
	}

	// Configure App B (same env) as a process with crash supervision, and App C (other env).
	fastCfg := state.Config{Kind: "process", Path: exe, Args: []string{"-test.run=^TestSlowFixture$", "--"}, Health: "/"}
	if err = h.Configure("owner", env1, "app-b", fastCfg, true); err != nil {
		t.Fatal(err)
	}
	if err = h.SetSupervision("owner", env1, "app-b", state.Supervision{
		Startup: "restore", Crash: true, Failures: 3, Backoff: 10, Limit: 3,
	}); err != nil {
		t.Fatal(err)
	}
	if err = h.Change("owner", env1, "app-b", "start"); err != nil {
		t.Fatal(err)
	}
	// Crash app-b so supervise can recover it while app-a is blocked.
	appB := readApp(t, db, env1, "app-b")
	if err = terminate(appB.Process); err != nil {
		t.Fatal(err)
	}
	waitExited(t, appB.Process)
	// First supervise tick schedules recovery (Due = now + backoff).
	now := time.Now()
	h.supervise(t.Context(), now)

	// Start Deploy for App A and wait until it is blocked inside client.Stage.
	deployADone := make(chan error, 1)
	go func() {
		deployADone <- h.Deploy(t.Context(), owner, env1, Approval{
			App: "site-a", Create: true,
			Release: state.Release{
				Source: "store", Repository: "test", Channel: "stable",
				Component: "site-a", Version: staticArt.Version, SHA: staticArt.SHA, Commit: staticArt.Source.Commit,
			},
		}, server.Client().Transport)
	}()

	select {
	case <-stageEntered:
	case <-time.After(5 * time.Second):
		t.Fatal("Deploy for site-a did not enter client.Stage")
	}

	// While App A is blocked in client.Stage:
	// 1) A second concurrent Deploy on the SAME App A must return ErrBusy.
	err = h.Deploy(t.Context(), owner, env1, Approval{
		App: "site-a", Create: true,
		Release: state.Release{
			Source: "store", Repository: "test", Channel: "stable",
			Component: "site-a", Version: staticArt.Version, SHA: staticArt.SHA, Commit: staticArt.Source.Commit,
		},
	}, server.Client().Transport)
	if !errors.Is(err, ErrBusy) {
		t.Fatalf("expected ErrBusy for duplicate Deploy on site-a, got %v", err)
	}

	// 2) Configure on an unrelated app in env2 must succeed without ErrBusy.
	if err = h.Configure("owner", env2, "app-c", fastCfg, true); err != nil {
		t.Fatalf("Configure on unrelated app-c failed during Deploy staging: %v", err)
	}

	// 3) Change (start) on app-c in env2 must succeed without ErrBusy.
	if err = h.Change("owner", env2, "app-c", "start"); err != nil {
		t.Fatalf("Change(start) on unrelated app-c failed during Deploy staging: %v", err)
	}

	// 4) InspectDefaults on app-b in env1 must succeed without ErrBusy.
	if _, err = h.InspectDefaults(t.Context(), owner, env1, Approval{
		App: "app-b",
		Release: state.Release{
			Source: "store", Repository: "test", Channel: "stable",
			Component: "svc-b", Version: procArt.Version, SHA: procArt.SHA, Commit: procArt.Source.Commit,
		},
	}, server.Client().Transport); err != nil {
		t.Fatalf("InspectDefaults on app-b failed during Deploy staging: %v", err)
	}

	// 5) SaveShared must succeed without ErrBusy.
	if err = h.SaveShared("owner", state.SharedChange{Name: "SHARED_KEY", Value: "secret-val"}); err != nil {
		t.Fatalf("SaveShared failed during Deploy staging: %v", err)
	}

	// 6) supervise crash recovery for app-b in the SAME env1 must succeed without skipping!
	h.supervise(t.Context(), now.Add(15*time.Second))
	recoveredB := readApp(t, db, env1, "app-b")
	if !alive(recoveredB.Process) || recoveredB.Process.PID == appB.Process.PID {
		t.Fatalf("supervise did not recover app-b while site-a was staging: old=%+v new=%+v", appB.Process, recoveredB.Process)
	}

	// Unblock Deploy for App A and verify it completes cleanly.
	close(releaseStage)
	if err = <-deployADone; err != nil {
		t.Fatalf("Deploy for site-a failed: %v", err)
	}

	// Now verify the same non-blocking behavior while an app is blocked in launchCtx readiness polling.
	slowCfg := state.Config{
		Kind:      "process",
		Path:      exe,
		Args:      []string{"-test.run=^TestSlowFixture$", "--"},
		Health:    "/",
		Variables: map[string]string{"TEST_START_DELAY_MS": "900"},
	}
	if err = h.Configure("owner", env1, "slow-a", slowCfg, true); err != nil {
		t.Fatal(err)
	}
	startSlowDone := make(chan error, 1)
	go func() {
		startSlowDone <- h.Change("owner", env1, "slow-a", "start")
	}()
	// Wait until slow-a is actively starting (inside launchCtx readiness polling).
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := h.starting.Load("/" + env1 + "/slow-a/"); ok {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, ok := h.starting.Load("/" + env1 + "/slow-a/"); !ok {
		t.Fatal("slow-a did not enter launchCtx")
	}

	// Duplicate Change(start) on the SAME slow-a must return ErrBusy.
	if err = h.Change("owner", env1, "slow-a", "start"); !errors.Is(err, ErrBusy) {
		t.Fatalf("expected ErrBusy for concurrent Change on slow-a, got %v", err)
	}

	// Unrelated Change(stop) on app-c in env2, Configure on app-d in SAME env1, and InspectDefaults must succeed!
	if err = h.Configure("owner", env1, "app-d", fastCfg, true); err != nil {
		t.Fatalf("Configure on app-d in same env failed during launchCtx: %v", err)
	}
	if err = h.Change("owner", env2, "app-c", "stop"); err != nil {
		t.Fatalf("Change(stop) on app-c failed during launchCtx: %v", err)
	}
	if _, err = h.InspectDefaults(t.Context(), owner, env1, Approval{
		App: "app-b",
		Release: state.Release{
			Source: "store", Repository: "test", Channel: "stable",
			Component: "svc-b", Version: procArt.Version, SHA: procArt.SHA, Commit: procArt.Source.Commit,
		},
	}, server.Client().Transport); err != nil {
		t.Fatalf("InspectDefaults failed during launchCtx: %v", err)
	}

	if err = <-startSlowDone; err != nil {
		t.Fatalf("slow-a start failed: %v", err)
	}
}

// TestConcurrentOverlappingReloadsUniquePorts verifies that two concurrent
// overlapping reloads in the same environment never select the same alternate port.
func TestConcurrentOverlappingReloadsUniquePorts(t *testing.T) {
	db, err := state.Open(filepath.Join(t.TempDir(), "data"), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	env := startupEnv(t, db)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	h, err := New(db, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stopAllTestProcesses(t, db) })

	cfg := state.Config{
		Kind:      "process",
		Path:      exe,
		Args:      []string{"-test.run=^TestSlowFixture$", "--"},
		Health:    "/",
		Parallel:  true,
		Variables: map[string]string{"TEST_START_DELAY_MS": "250"},
	}
	const count = 4
	for i := range count {
		key := fmt.Sprintf("app%d", i)
		if err = h.Configure("tester", env, key, cfg, true); err != nil {
			t.Fatal(err)
		}
		if err = h.Change("tester", env, key, "start"); err != nil {
			t.Fatal(err)
		}
	}

	// Trigger overlapping reloads concurrently across all 4 apps in the same env.
	// Every reload must allocate an alternate port from FreePorts concurrently.
	errs := make([]error, count)
	var wg sync.WaitGroup
	wg.Add(count)
	for i := range count {
		go func(idx int) {
			defer wg.Done()
			errs[idx] = h.Change("tester", env, fmt.Sprintf("app%d", idx), "reload")
		}(i)
	}
	wg.Wait()

	seenPorts := map[int]string{}
	for i := range count {
		key := fmt.Sprintf("app%d", i)
		if errs[i] != nil {
			t.Fatalf("concurrent reload of %s failed: %v", key, errs[i])
		}
		a := readApp(t, db, env, key)
		if !alive(a.Process) {
			t.Fatalf("reloaded %s is not alive", key)
		}
		if prev, dup := seenPorts[a.Process.Port]; dup {
			t.Fatalf("port collision: %s and %s both selected port %d", prev, key, a.Process.Port)
		}
		seenPorts[a.Process.Port] = key
	}
}

// TestControlEnvironmentAndStopAllLockHierarchyAndOrder verifies that
// ControlEnvironment and StopAll reject conflicting per-application mutations
// with ErrBusy while active, allow unrelated environment operations during
// ControlEnvironment, and preserve deterministic EnvironmentResult and
// StopAllResult ordering.
func TestControlEnvironmentAndStopAllLockHierarchyAndOrder(t *testing.T) {
	db, err := state.Open(filepath.Join(t.TempDir(), "data"), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	env1 := startupEnv(t, db)
	env2 := startupEnv(t, db)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	h, err := New(db, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stopAllTestProcesses(t, db) })

	slowStopCfg := state.Config{
		Kind:      "process",
		Path:      exe,
		Args:      []string{"-test.run=^TestSlowFixture$", "--"},
		Health:    "/",
		Variables: map[string]string{"TEST_STOP_DELAY_MS": "500"},
	}
	fastCfg := state.Config{
		Kind:   "process",
		Path:   exe,
		Args:   []string{"-test.run=^TestSlowFixture$", "--"},
		Health: "/",
	}

	keys := []string{"alpha", "beta", "gamma"}
	for _, key := range keys {
		if err = h.Configure("tester", env1, key, slowStopCfg, true); err != nil {
			t.Fatal(err)
		}
		if err = h.Change("tester", env1, key, "start"); err != nil {
			t.Fatal(err)
		}
	}
	if err = h.Configure("tester", env2, "other", fastCfg, true); err != nil {
		t.Fatal(err)
	}

	// Start ControlEnvironment(stop) on env1.
	type envRes struct {
		results []EnvironmentResult
		err     error
	}
	envDone := make(chan envRes, 1)
	go func() {
		r, e := h.ControlEnvironment(t.Context(), "tester", env1, "stop", true)
		envDone <- envRes{r, e}
	}()

	// Wait until env1 is paused (ControlEnvironment holds env1 lock and is stopping apps).
	deadline := time.Now().Add(3 * time.Second)
	for !h.Paused(env1) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !h.Paused(env1) {
		t.Fatal("ControlEnvironment did not pause env1 before stopping")
	}

	// Per-app mutation inside env1 must fail with ErrBusy.
	if err = h.Change("tester", env1, "alpha", "stop"); !errors.Is(err, ErrBusy) {
		t.Fatalf("expected ErrBusy for Change inside locked env1, got %v", err)
	}
	// StopAll must also fail with ErrBusy while ControlEnvironment holds env1 lock.
	if _, err = h.StopAll(t.Context(), "tester"); !errors.Is(err, ErrBusy) {
		t.Fatalf("expected ErrBusy for StopAll while ControlEnvironment is active, got %v", err)
	}
	// Mutation in unrelated env2 must SUCCEED while env1 is locked!
	if err = h.Change("tester", env2, "other", "start"); err != nil {
		t.Fatalf("Change in unrelated env2 failed while env1 was locked: %v", err)
	}

	res := <-envDone
	if res.err != nil {
		t.Fatalf("ControlEnvironment(stop) failed: %v", res.err)
	}
	if len(res.results) != len(keys) {
		t.Fatalf("unexpected EnvironmentResult length: %+v", res.results)
	}
	for i, key := range keys {
		if res.results[i].App != key || res.results[i].Status != "stopped" {
			t.Fatalf("non-deterministic EnvironmentResult[%d]: got %+v want app=%s status=stopped", i, res.results[i], key)
		}
	}

	// Resume env1 with ControlEnvironment(start) and verify deterministic ordering & unpause.
	started, err := h.ControlEnvironment(t.Context(), "tester", env1, "start", true)
	if err != nil {
		t.Fatalf("ControlEnvironment(start) failed: %v", err)
	}
	if h.Paused(env1) {
		t.Fatal("env1 remained paused after ControlEnvironment(start)")
	}
	for i, key := range keys {
		if started[i].App != key || started[i].Status != "started" {
			t.Fatalf("non-deterministic start EnvironmentResult[%d]: got %+v want app=%s status=started", i, started[i], key)
		}
	}

	// Now test StopAll lock exclusivity and deterministic ordering across env1 and env2.
	type stopRes struct {
		summary StopAllSummary
		err     error
	}
	stopDone := make(chan stopRes, 1)
	go func() {
		s, e := h.StopAll(t.Context(), "tester")
		stopDone <- stopRes{s, e}
	}()

	// Wait until StopAll has acquired the host lock (env1 apps take 500ms to stop).
	deadline = time.Now().Add(3 * time.Second)
	for !h.locks.isBusy(env2, "other") && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if err = h.Change("tester", env2, "other", "stop"); !errors.Is(err, ErrBusy) {
		t.Fatalf("expected Change to observe ErrBusy while StopAll was active, got %v", err)
	}

	sr := <-stopDone
	if sr.err != nil || sr.summary.Failed != 0 || sr.summary.Stopped != 4 {
		t.Fatalf("StopAll failed: summary=%+v err=%v", sr.summary, sr.err)
	}
	// Verify deterministic ordering matches db.Applications("") order.
	allApps, err := db.Applications("")
	if err != nil {
		t.Fatal(err)
	}
	if len(sr.summary.Results) != len(allApps) {
		t.Fatalf("unexpected StopAllResult count: %d vs %d", len(sr.summary.Results), len(allApps))
	}
	for i, a := range allApps {
		got := sr.summary.Results[i]
		if got.Environment != a.Environment || got.App != a.Key || got.Status != "stopped" {
			t.Fatalf("non-deterministic StopAllResult[%d]: got %+v want %s/%s stopped", i, got, a.Environment, a.Key)
		}
	}
}
