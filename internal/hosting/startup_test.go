package hosting

import (
	"crypto/rand"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func TestStartupFixture(t *testing.T) {
	if os.Getenv("HOST") != "127.0.0.1" || os.Getenv("PORT") == "" {
		return
	}
	err := http.ListenAndServe("127.0.0.1:"+os.Getenv("PORT"), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, os.Getpid())
	}))
	t.Fatal(err)
}

func startupEnv(t *testing.T, db *state.Store) string {
	t.Helper()
	for n := 0; n < 32; n++ {
		key := "lab"
		if n > 0 {
			key = fmt.Sprintf("lab%d", n)
		}
		e, err := db.CreateEnvironment("tester", key, key)
		if err != nil {
			continue
		}
		l, err := net.Listen("tcp4", target(e.Port))
		if err == nil {
			l.Close()
			return key
		}
	}
	t.Fatal("no free environment port block")
	return ""
}

func waitExited(t *testing.T, p state.Process) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !exited(p) && time.Now().Before(deadline) {
		time.Sleep(25 * time.Millisecond)
	}
	if !exited(p) {
		t.Fatalf("process %d did not exit", p.PID)
	}
}

func stopAllTestProcesses(t *testing.T, db *state.Store) {
	t.Helper()
	apps, err := db.Applications("")
	if err != nil {
		return
	}
	for _, a := range apps {
		if alive(a.Process) {
			_ = terminate(a.Process)
			deadline := time.Now().Add(3 * time.Second)
			for alive(a.Process) && time.Now().Before(deadline) {
				time.Sleep(25 * time.Millisecond)
			}
		}
	}
}

func readApp(t *testing.T, db *state.Store, env, key string) state.Application {
	t.Helper()
	apps, err := db.Applications(env)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range apps {
		if a.Key == key {
			return a
		}
	}
	t.Fatal("missing application", key)
	return state.Application{}
}

func proxyPID(t *testing.T, h *Host, env, key string) (int, int) {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "http://example.test/"+env+"/"+key+"/", nil))
	if w.Code != 200 {
		return 0, w.Code
	}
	var pid int
	if _, err := fmt.Sscanf(w.Body.String(), "%d", &pid); err != nil {
		t.Fatalf("invalid pid response %q", w.Body.String())
	}
	return pid, w.Code
}

func TestStartupReconciliationAndStopAll(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	db, err := state.Open(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	env := startupEnv(t, db)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cfg := state.Config{Kind: "process", Path: exe, Args: []string{"-test.run=^TestStartupFixture$", "--"}, Health: "/"}
	h, err := New(db, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stopAllTestProcesses(t, db) })
	if err = h.Configure("tester", env, "service", cfg, true); err != nil {
		t.Fatal(err)
	}
	restore := state.Supervision{Startup: "restore", Failures: 3, Backoff: 10, Limit: 3}
	if err = h.SetSupervision("tester", env, "service", restore); err != nil {
		t.Fatal(err)
	}
	if err = h.Change("tester", env, "service", "start"); err != nil {
		t.Fatal(err)
	}
	first := readApp(t, db, env, "service")
	pid, code := proxyPID(t, h, env, "service")
	if code != 200 || pid != first.Process.PID {
		t.Fatal("initial process", pid, code, first.Process)
	}

	// A launcher restart adopts the verified live child and does not duplicate it.
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = state.Open(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	h, err = New(db, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	h.ReconcileStartup(t.Context())
	adopted := readApp(t, db, env, "service")
	if adopted.Process != first.Process || !alive(adopted.Process) {
		t.Fatal("process not adopted", adopted.Process, first.Process)
	}
	pid, code = proxyPID(t, h, env, "service")
	if code != 200 || pid != first.Process.PID {
		t.Fatal("adopted process route", pid, code)
	}
	logs, err := h.Logs(env, "service")
	if err != nil || strings.Count(logs, "TestStartupFixture") > 2 || strings.Contains(logs, "wrong") {
		t.Fatal("unexpected logs", logs, err)
	}

	// Restore mode starts a previously active process when its child died
	// while the launcher was down.
	if err = terminate(adopted.Process); err != nil {
		t.Fatal(err)
	}
	waitExited(t, adopted.Process)
	h.ReconcileStartup(t.Context())
	restored := readApp(t, db, env, "service")
	if !alive(restored.Process) || restored.Process.PID == adopted.Process.PID {
		t.Fatal("restore did not start process", restored.Process, adopted.Process)
	}
	pid, code = proxyPID(t, h, env, "service")
	if code != 200 || pid != restored.Process.PID {
		t.Fatal("restored route", pid, code)
	}

	// Manual mode leaves a dead desired process stopped.
	if err = h.SetSupervision("tester", env, "service", state.Supervision{Startup: "manual", Failures: 3, Backoff: 10, Limit: 3}); err != nil {
		t.Fatal(err)
	}
	if err = terminate(restored.Process); err != nil {
		t.Fatal(err)
	}
	waitExited(t, restored.Process)
	h.ReconcileStartup(t.Context())
	manual := readApp(t, db, env, "service")
	if alive(manual.Process) || manual.Process != restored.Process {
		t.Fatal("manual mode started process", manual.Process)
	}
	if _, code = proxyPID(t, h, env, "service"); code == 200 {
		t.Fatal("stopped manual process still served traffic")
	}

	// Always mode starts an application that was stopped before the restart.
	if err = h.Configure("tester", env, "auto", cfg, true); err != nil {
		t.Fatal(err)
	}
	if err = h.SetSupervision("tester", env, "auto", state.Supervision{Startup: "always", Failures: 3, Backoff: 10, Limit: 3}); err != nil {
		t.Fatal(err)
	}
	h.ReconcileStartup(t.Context())
	auto := readApp(t, db, env, "auto")
	if !alive(auto.Process) || auto.Active == nil {
		t.Fatal("always mode did not start process", auto.Process)
	}
	if pid, code = proxyPID(t, h, env, "auto"); code != 200 || pid != auto.Process.PID {
		t.Fatal("auto route", pid, code)
	}

	// Stop-all explicitly stops every running application and is audited.
	siteDir := t.TempDir()
	if err = os.WriteFile(filepath.Join(siteDir, "index.html"), []byte("ok"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = h.Configure("tester", env, "site", state.Config{Kind: "static", Path: siteDir}, true); err != nil {
		t.Fatal(err)
	}
	if err = h.Change("tester", env, "site", "start"); err != nil {
		t.Fatal(err)
	}
	summary, err := h.StopAll(t.Context(), "owner")
	if err != nil || summary.Stopped < 2 || summary.Failed != 0 {
		t.Fatal("stop-all", summary, err)
	}
	if alive(readApp(t, db, env, "auto").Process) || readApp(t, db, env, "site").Active != nil {
		t.Fatal("stop-all left applications active")
	}
	events, err := db.Audit()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, event := range events {
		if event.Action == "applications.stop-all" && event.Actor == "owner" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("stop-all not audited")
	}
}

func TestStartupSkipsPausedAndPending(t *testing.T) {
	db, err := state.Open(filepath.Join(t.TempDir(), "data"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	env := startupEnv(t, db)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cfg := state.Config{Kind: "process", Path: exe, Args: []string{"-test.run=^TestStartupFixture$", "--"}, Health: "/"}
	h, err := New(db, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	if err = h.Configure("tester", env, "paused", cfg, true); err != nil {
		t.Fatal(err)
	}
	if err = h.SetSupervision("tester", env, "paused", state.Supervision{Startup: "always", Failures: 3, Backoff: 10, Limit: 3}); err != nil {
		t.Fatal(err)
	}
	if _, err = h.ControlEnvironment(t.Context(), "tester", env, "stop", true); err != nil {
		t.Fatal(err)
	}
	other := startupEnv(t, db)
	if err = h.Configure("tester", other, "pending", cfg, true); err != nil {
		t.Fatal(err)
	}
	if err = h.SetSupervision("tester", other, "pending", state.Supervision{Startup: "restore", Failures: 3, Backoff: 10, Limit: 3}); err != nil {
		t.Fatal(err)
	}
	// Simulate a previously active process with an unapplied settings edit.
	pending := readApp(t, db, other, "pending")
	pending.Active = &cfg
	if err = h.db.Transition("tester", pending, "start"); err != nil {
		t.Fatal(err)
	}
	changed := cfg
	changed.Args = []string{"-test.run=^$"}
	if err = h.Configure("tester", other, "pending", changed, false); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stopAllTestProcesses(t, db) })
	h.ReconcileStartup(t.Context())
	if alive(readApp(t, db, env, "paused").Process) {
		t.Fatal("paused environment started process")
	}
	if alive(readApp(t, db, other, "pending").Process) {
		t.Fatal("pending configuration was activated")
	}
}

func TestRecoveredAlwaysProcessWaitsForOperator(t *testing.T) {
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	root := t.TempDir()
	db, err := state.Open(filepath.Join(root, "original"), "")
	must(err)
	defer db.Close()
	env := startupEnv(t, db)
	exe, err := os.Executable()
	must(err)
	must(db.ConfigureApp("tester", env, "service", state.Config{
		Kind: "process", Path: exe, Args: []string{"-test.run=^TestStartupFixture$", "--"}, Health: "/",
	}, true))
	must(db.SetSupervision("tester", env, "service", state.Supervision{
		Startup: "always", Failures: 3, Backoff: 10, Limit: 3,
	}))
	pass := rand.Text()
	file, dir := filepath.Join(root, "recovery.age"), filepath.Join(root, "recovered")
	must(db.Backup(file, pass))
	must(state.Restore(dir, file, pass))
	recovered, err := state.Open(dir, "")
	must(err)
	defer recovered.Close()
	defer stopAllTestProcesses(t, recovered)
	h, err := New(recovered, "example.test")
	must(err)
	h.ReconcileStartup(t.Context())
	app := readApp(t, recovered, env, "service")
	if app.Active != nil || app.Process.PID != 0 || !h.Paused(env) || app.Supervision.StartupMode() != "always" {
		t.Fatalf("recovery did not hold the startup policy, pid=%d paused=%v", app.Process.PID, h.Paused(env))
	}
	_, err = h.ControlEnvironment(t.Context(), "tester", env, "start", true)
	must(err)
	must(h.Change("tester", env, "service", "start"))
	if pid, code := proxyPID(t, h, env, "service"); code != 200 || pid == 0 {
		t.Fatal("explicit start after restore", code)
	}
}
